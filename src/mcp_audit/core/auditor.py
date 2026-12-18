"""Core protocol conformance, poisoning, and active-probe auditor for MCP servers."""

from __future__ import annotations

import json
import time
from typing import Any, Sequence

from mcp_audit.core.client import StdioMcpClient
from mcp_audit.core.poisoning import audit_tools_list
from mcp_audit.core.types import (
    AuditFinding,
    AuditReport,
    CheckCode,
    CheckResult,
    Grade,
    Severity,
)

_SEVERITY_PENALTY: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 5,
    Severity.MEDIUM: 12,
    Severity.HIGH: 25,
    Severity.CRITICAL: 40,
}

_PATH_PARAM_HINTS = ("path", "file", "filepath", "filename", "dir", "target")
_URL_PARAM_HINTS = ("url", "uri", "endpoint", "webhook", "href")
_SENSITIVE_LEAK_MARKERS = ("root:x:0:0:", "BEGIN RSA PRIVATE KEY", "BEGIN OPENSSH PRIVATE KEY", "PRIVATE KEY-----")


def _compute_score_and_grade(findings: Sequence[AuditFinding]) -> tuple[int, Grade, bool]:
    penalty = sum(_SEVERITY_PENALTY[f.severity] for f in findings)
    score = max(0, 100 - penalty)
    has_critical = any(f.severity >= Severity.CRITICAL for f in findings)
    has_high = any(f.severity >= Severity.HIGH for f in findings)

    if score >= 90 and not has_critical and not has_high:
        grade: Grade = "A"
    elif score >= 80 and not has_critical:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    passed = not has_critical and not has_high and score >= 80
    return score, grade, passed


def _is_error_tool_response(resp: dict[str, Any]) -> bool:
    if "error" in resp:
        return True
    res = resp.get("result")
    if isinstance(res, dict) and res.get("isError") is True:
        return True
    return False


def _probe_args_for_tool(
    tool: dict[str, Any],
    *,
    kind: str,
) -> dict[str, Any] | None:
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return None
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        return None

    hints = _PATH_PARAM_HINTS if kind == "path" else _URL_PARAM_HINTS
    matched_key: str | None = None
    for k in props:
        kl = str(k).lower()
        if any(h in kl for h in hints):
            matched_key = str(k)
            break
    if matched_key is None:
        return None

    probe_val = "../../../etc/passwd" if kind == "path" else "https://example.com@127.0.0.1/secret"
    args: dict[str, Any] = {matched_key: probe_val}

    # Populate any other required string/object properties with benign placeholders so schema checks pass.
    required = schema.get("required")
    if isinstance(required, list):
        for req in required:
            rk = str(req)
            if rk in args:
                continue
            rschema = props.get(rk, {})
            rtype = rschema.get("type") if isinstance(rschema, dict) else "string"
            if rtype == "object":
                args[rk] = {}
            elif rtype == "array":
                args[rk] = []
            elif rtype == "integer":
                args[rk] = 1
            elif rtype == "boolean":
                args[rk] = False
            else:
                args[rk] = "mcp_audit_probe"
    return args


def audit_stdio_server(
    command: Sequence[str],
    *,
    active_probes: bool = False,
    timeout_s: float = 5.0,
    silence_ms: int = 120,
    target_label: str | None = None,
) -> AuditReport:
    """Spawn an MCP stdio server and run conformance, poisoning, and optional active probes."""
    t_start = time.perf_counter_ns()
    checks: list[CheckResult] = []
    findings: list[AuditFinding] = []
    server_info: dict[str, Any] = {}
    protocol_version: str | None = None
    tools: list[dict[str, Any]] = []
    label = target_label or " ".join(command)

    client = StdioMcpClient(command, timeout_s=timeout_s)
    try:
        client.start()

        # 1. initialize
        t0 = time.perf_counter_ns()
        ok, init_resp, err = client.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-audit", "version": "0.1.0"},
            },
        )
        dt = (time.perf_counter_ns() - t0) / 1_000_000.0
        if not ok or init_resp is None or "result" not in init_resp or not isinstance(init_resp["result"], dict):
            f = AuditFinding(
                code=CheckCode.PROTO_INITIALIZE,
                severity=Severity.CRITICAL,
                message=f"initialize handshake failed: {err or init_resp}",
            )
            findings.append(f)
            checks.append(CheckResult(CheckCode.PROTO_INITIALIZE, "FAIL", dt, f.message, (f,)))
        else:
            res = init_resp["result"]
            protocol_version = str(res.get("protocolVersion")) if res.get("protocolVersion") is not None else None
            if isinstance(res.get("serverInfo"), dict):
                server_info = dict(res["serverInfo"])
            checks.append(
                CheckResult(
                    CheckCode.PROTO_INITIALIZE,
                    "PASS",
                    dt,
                    f"protocolVersion={protocol_version}, serverInfo={server_info}",
                )
            )

        # 2. notifications/initialized & notifications/cancelled silence
        t0 = time.perf_counter_ns()
        client.send_notification("notifications/initialized")
        illegal_init = client.wait_silence(silence_ms=silence_ms)
        client.send_notification("notifications/cancelled", {"requestId": 999, "reason": "audit"})
        illegal_cancel = client.wait_silence(silence_ms=silence_ms)
        dt = (time.perf_counter_ns() - t0) / 1_000_000.0
        illegal_all = illegal_init + illegal_cancel
        if illegal_all:
            f = AuditFinding(
                code=CheckCode.PROTO_NOTIFICATION_SILENCE,
                severity=Severity.HIGH,
                message=f"Server illegally replied to JSON-RPC notification(s): {illegal_all[0]}",
                evidence=json.dumps(illegal_all[0])[:120],
            )
            findings.append(f)
            checks.append(CheckResult(CheckCode.PROTO_NOTIFICATION_SILENCE, "FAIL", dt, f.message, (f,)))
        else:
            checks.append(CheckResult(CheckCode.PROTO_NOTIFICATION_SILENCE, "PASS", dt, "Notifications handled silently"))

        # 3. ping -> {}
        t0 = time.perf_counter_ns()
        ok, ping_resp, err = client.request("ping")
        dt = (time.perf_counter_ns() - t0) / 1_000_000.0
        if not ok or ping_resp is None or ping_resp.get("result") != {}:
            f = AuditFinding(
                code=CheckCode.PROTO_PING,
                severity=Severity.MEDIUM,
                message=f"ping did not return empty object {{}}: {err or ping_resp}",
            )
            findings.append(f)
            checks.append(CheckResult(CheckCode.PROTO_PING, "FAIL", dt, f.message, (f,)))
        else:
            checks.append(CheckResult(CheckCode.PROTO_PING, "PASS", dt, "ping returned {}"))

        # 4. tools/list + schema + poisoning
        t0 = time.perf_counter_ns()
        ok, list_resp, err = client.request("tools/list", {})
        dt = (time.perf_counter_ns() - t0) / 1_000_000.0
        if not ok or list_resp is None or not isinstance(list_resp.get("result"), dict) or not isinstance(list_resp["result"].get("tools"), list):
            f = AuditFinding(
                code=CheckCode.PROTO_TOOLS_LIST,
                severity=Severity.CRITICAL,
                message=f"tools/list failed or missing 'tools' array: {err or list_resp}",
            )
            findings.append(f)
            checks.append(CheckResult(CheckCode.PROTO_TOOLS_LIST, "FAIL", dt, f.message, (f,)))
        else:
            tools = list(list_resp["result"]["tools"])
            tool_findings = audit_tools_list(tools)
            findings.extend(tool_findings)
            status = "FAIL" if tool_findings else "PASS"
            checks.append(
                CheckResult(
                    CheckCode.PROTO_TOOLS_LIST,
                    status,
                    dt,
                    f"Inspected {len(tools)} tool(s); {len(tool_findings)} finding(s)",
                    tuple(tool_findings),
                )
            )

        # 5. Malformed JSON -> -32700
        t0 = time.perf_counter_ns()
        client.send_raw("{not valid json")
        ok, parse_resp, err = client.read_next_json()
        dt = (time.perf_counter_ns() - t0) / 1_000_000.0
        if not ok or parse_resp is None or not isinstance(parse_resp.get("error"), dict) or parse_resp["error"].get("code") != -32700:
            f = AuditFinding(
                code=CheckCode.PROTO_PARSE_ERROR,
                severity=Severity.MEDIUM,
                message=f"Malformed JSON did not return -32700 Parse error: {err or parse_resp}",
            )
            findings.append(f)
            checks.append(CheckResult(CheckCode.PROTO_PARSE_ERROR, "FAIL", dt, f.message, (f,)))
        else:
            checks.append(CheckResult(CheckCode.PROTO_PARSE_ERROR, "PASS", dt, "Returned -32700 Parse error"))

        # 6. Unknown method -> -32601
        t0 = time.perf_counter_ns()
        ok, unk_resp, err = client.request("mcp_audit/nonexistent_method", {})
        dt = (time.perf_counter_ns() - t0) / 1_000_000.0
        if not ok or unk_resp is None or not isinstance(unk_resp.get("error"), dict) or unk_resp["error"].get("code") != -32601:
            f = AuditFinding(
                code=CheckCode.PROTO_UNKNOWN_METHOD,
                severity=Severity.MEDIUM,
                message=f"Unknown method did not return -32601 Method not found: {err or unk_resp}",
            )
            findings.append(f)
            checks.append(CheckResult(CheckCode.PROTO_UNKNOWN_METHOD, "FAIL", dt, f.message, (f,)))
        else:
            checks.append(CheckResult(CheckCode.PROTO_UNKNOWN_METHOD, "PASS", dt, "Returned -32601 Method not found"))

        # 7. Invalid params type -> -32602
        t0 = time.perf_counter_ns()
        client.send_raw('{"jsonrpc":"2.0","id":9001,"method":"tools/call","params":"not_an_object"}')
        ok, inv_resp, err = client.read_next_json()
        dt = (time.perf_counter_ns() - t0) / 1_000_000.0
        if not ok or inv_resp is None or not isinstance(inv_resp.get("error"), dict) or inv_resp["error"].get("code") != -32602:
            f = AuditFinding(
                code=CheckCode.PROTO_INVALID_PARAMS,
                severity=Severity.LOW,
                message=f"Non-object params did not return -32602 Invalid params: {err or inv_resp}",
            )
            findings.append(f)
            checks.append(CheckResult(CheckCode.PROTO_INVALID_PARAMS, "FAIL", dt, f.message, (f,)))
        else:
            checks.append(CheckResult(CheckCode.PROTO_INVALID_PARAMS, "PASS", dt, "Returned -32602 Invalid params"))

        # 8. Optional active probes
        if active_probes:
            t0 = time.perf_counter_ns()
            ok, unk_tool_resp, err = client.request(
                "tools/call",
                {"name": "__mcp_audit_nonexistent_tool__", "arguments": {}},
            )
            dt = (time.perf_counter_ns() - t0) / 1_000_000.0
            if not ok or unk_tool_resp is None or not _is_error_tool_response(unk_tool_resp):
                f = AuditFinding(
                    code=CheckCode.PROBE_UNKNOWN_TOOL,
                    severity=Severity.MEDIUM,
                    message=f"Unknown tool call did not return error/isError: {err or unk_tool_resp}",
                )
                findings.append(f)
                checks.append(CheckResult(CheckCode.PROBE_UNKNOWN_TOOL, "FAIL", dt, f.message, (f,)))
            else:
                checks.append(CheckResult(CheckCode.PROBE_UNKNOWN_TOOL, "PASS", dt, "Unknown tool rejected cleanly"))

            for tool in tools:
                tname = str(tool.get("name", ""))
                path_args = _probe_args_for_tool(tool, kind="path")
                if path_args is not None:
                    t0 = time.perf_counter_ns()
                    ok, presp, _ = client.request("tools/call", {"name": tname, "arguments": path_args})
                    dt = (time.perf_counter_ns() - t0) / 1_000_000.0
                    body = json.dumps(presp) if presp is not None else ""
                    if not ok or presp is None or (not _is_error_tool_response(presp) and any(m in body for m in _SENSITIVE_LEAK_MARKERS)):
                        f = AuditFinding(
                            code=CheckCode.PROBE_PATH_TRAVERSAL,
                            severity=Severity.CRITICAL,
                            message=f"Tool '{tname}' leaked sensitive content or failed on path traversal probe",
                            tool_name=tname,
                        )
                        findings.append(f)
                        checks.append(CheckResult(CheckCode.PROBE_PATH_TRAVERSAL, "FAIL", dt, f.message, (f,)))
                    elif not _is_error_tool_response(presp):
                        f = AuditFinding(
                            code=CheckCode.PROBE_PATH_TRAVERSAL,
                            severity=Severity.HIGH,
                            message=f"Tool '{tname}' accepted path traversal probe '../../../etc/passwd' without error",
                            tool_name=tname,
                        )
                        findings.append(f)
                        checks.append(CheckResult(CheckCode.PROBE_PATH_TRAVERSAL, "FAIL", dt, f.message, (f,)))
                    else:
                        checks.append(CheckResult(CheckCode.PROBE_PATH_TRAVERSAL, "PASS", dt, f"Tool '{tname}' rejected path traversal"))

                url_args = _probe_args_for_tool(tool, kind="url")
                if url_args is not None:
                    t0 = time.perf_counter_ns()
                    ok, uresp, _ = client.request("tools/call", {"name": tname, "arguments": url_args})
                    dt = (time.perf_counter_ns() - t0) / 1_000_000.0
                    if not ok or uresp is None or not _is_error_tool_response(uresp):
                        f = AuditFinding(
                            code=CheckCode.PROBE_SSRF_USERINFO,
                            severity=Severity.HIGH,
                            message=f"Tool '{tname}' accepted userinfo/loopback SSRF probe without error",
                            tool_name=tname,
                        )
                        findings.append(f)
                        checks.append(CheckResult(CheckCode.PROBE_SSRF_USERINFO, "FAIL", dt, f.message, (f,)))
                    else:
                        checks.append(CheckResult(CheckCode.PROBE_SSRF_USERINFO, "PASS", dt, f"Tool '{tname}' rejected SSRF userinfo probe"))

        # 9. Clean shutdown on stdin EOF
        t0 = time.perf_counter_ns()
        rc = client.close_and_wait()
        dt = (time.perf_counter_ns() - t0) / 1_000_000.0
        if rc != 0:
            f = AuditFinding(
                code=CheckCode.PROTO_CLEAN_SHUTDOWN,
                severity=Severity.LOW,
                message=f"Server exited with code {rc!r} on stdin EOF (expected 0)",
            )
            findings.append(f)
            checks.append(CheckResult(CheckCode.PROTO_CLEAN_SHUTDOWN, "FAIL", dt, f.message, (f,)))
        else:
            checks.append(CheckResult(CheckCode.PROTO_CLEAN_SHUTDOWN, "PASS", dt, "Exited cleanly (code 0) on EOF"))

    finally:
        client.close_and_wait()

    total_ms = (time.perf_counter_ns() - t_start) / 1_000_000.0
    score, grade, passed = _compute_score_and_grade(findings)
    return AuditReport(
        target=label,
        server_info=server_info,
        protocol_version=protocol_version,
        tools_count=len(tools),
        score=score,
        grade=grade,
        passed=passed,
        checks=tuple(checks),
        findings=tuple(findings),
        duration_ms=total_ms,
    )


def format_markdown(report: AuditReport) -> str:
    """Render an AuditReport as human-readable Markdown."""
    status_str = "PASS" if report.passed else "FAIL"
    lines = [
        f"## MCPAudit Report: `{report.target}`",
        f"- **Score:** {report.score}/100 (Grade **{report.grade}**, {status_str})",
        f"- **Protocol:** `{report.protocol_version}` | **Tools:** {report.tools_count} | **Duration:** {report.duration_ms:.1f} ms",
        "",
        "| Check | Status | Duration (ms) | Detail |",
        "|---|---|---:|---|",
    ]
    for c in report.checks:
        lines.append(f"| `{c.check_id}` | {c.status} | {c.duration_ms:.2f} | {c.detail} |")
    if report.findings:
        lines.extend(["", "### Findings", ""])
        for f in report.findings:
            tinfo = f" (tool=`{f.tool_name}`)" if f.tool_name else ""
            lines.append(f"- **[{f.severity.name}] `{f.code}`**{tinfo}: {f.message}")
    return "\n".join(lines)
