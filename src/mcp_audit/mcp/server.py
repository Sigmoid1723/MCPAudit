"""Strict zero-dependency MCP JSON-RPC 2.0 server exposing MCPAudit tools."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from mcp_audit.core.auditor import audit_stdio_server, format_markdown
from mcp_audit.core.canonical import canonical_dumps
from mcp_audit.core.poisoning import audit_tools_list


class McpAuditServer:
    """Zero-dependency MCP JSON-RPC 2.0 server for auditing MCP manifests and stdio servers."""

    def _ok(self, req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _err(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def _tool_ok(self, payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": canonical_dumps(payload)}],
            "structuredContent": payload,
            "isError": is_error,
        }

    def handle_jsonrpc(self, message: dict[str, Any] | str) -> dict[str, Any] | None:
        try:
            req = json.loads(message) if isinstance(message, str) else message
        except json.JSONDecodeError as exc:
            return self._err(None, -32700, f"Parse error: {exc}")

        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return self._err(req.get("id") if isinstance(req, dict) else None, -32600, "Invalid Request")

        if "id" not in req:
            return None

        req_id = req["id"]
        method = req["method"]
        params = req.get("params") or {}
        if not isinstance(params, dict):
            return self._err(req_id, -32602, "params must be an object")

        if method == "ping":
            return self._ok(req_id, {})

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mcp-audit", "version": "0.1.0"},
                },
            )

        if method == "tools/list":
            return self._ok(
                req_id,
                {
                    "tools": [
                        {
                            "name": "audit_tools_manifest",
                            "description": "Audit a tools/list JSON array for schema defects and tool poisoning",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"tools": {"type": "array", "items": {"type": "object"}}},
                                "required": ["tools"],
                            },
                        },
                        {
                            "name": "audit_stdio_server",
                            "description": "Run deterministic conformance and security audit against an MCP stdio server command",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "command": {"type": "array", "items": {"type": "string"}},
                                    "active_probes": {"type": "boolean"},
                                },
                                "required": ["command"],
                            },
                        },
                    ]
                },
            )

        if method == "tools/call":
            tname = params.get("name")
            args = params.get("arguments") or {}
            if not isinstance(tname, str) or not isinstance(args, dict):
                return self._err(req_id, -32602, "tools/call requires name (str) and arguments (object)")

            if tname == "audit_tools_manifest":
                tools = args.get("tools")
                if not isinstance(tools, list):
                    return self._ok(req_id, self._tool_ok({"error": "tools must be a list"}, is_error=True))
                findings = audit_tools_list(tools)
                return self._ok(
                    req_id,
                    self._tool_ok(
                        {
                            "tools_count": len(tools),
                            "findings_count": len(findings),
                            "findings": [f.to_canonical_dict() for f in findings],
                        },
                        is_error=bool(findings),
                    ),
                )

            if tname == "audit_stdio_server":
                cmd = args.get("command")
                if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
                    return self._ok(req_id, self._tool_ok({"error": "command must be a non-empty string list"}, is_error=True))
                active = bool(args.get("active_probes", False))
                rep = audit_stdio_server(cmd, active_probes=active)
                payload = rep.to_canonical_dict()
                payload["markdown"] = format_markdown(rep)
                return self._ok(req_id, self._tool_ok(payload, is_error=not rep.passed))

            return self._ok(req_id, self._tool_ok({"error": f"Unknown tool '{tname}'"}, is_error=True))

        return self._err(req_id, -32601, f"Method not found: {method}")


def serve_stdio(
    server: McpAuditServer,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    for line in in_stream:
        stripped = line.strip()
        if not stripped:
            continue
        resp = server.handle_jsonrpc(stripped)
        if resp is None:
            continue
        out_stream.write(canonical_dumps(resp) + "\n")
        out_stream.flush()
