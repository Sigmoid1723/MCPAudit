"""Unified CLI for MCPAudit (scan, check-tools, mcp-serve, bench)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from mcp_audit.bench.export import export_paper_artifacts
from mcp_audit.bench.runner import format_benchmark_markdown, run_benchmark
from mcp_audit.core.auditor import audit_stdio_server, format_markdown
from mcp_audit.core.poisoning import audit_tools_list
from mcp_audit.mcp.server import McpAuditServer, serve_stdio


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-audit", description="MCPAudit Deterministic MCP Conformance & Security Auditor")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Audit a live stdio MCP server command")
    p_scan.add_argument("--active-probes", action="store_true", help="Send safe non-destructive path/SSRF/unknown-tool probes")
    p_scan.add_argument("--timeout", type=float, default=5.0)
    p_scan.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_scan.add_argument("server_cmd", nargs=argparse.REMAINDER)

    # check-tools
    p_tools = sub.add_parser("check-tools", help="Audit a tools/list JSON file for schema defects and tool poisoning")
    p_tools.add_argument("--tools", type=Path, required=True)
    p_tools.add_argument("--format", choices=["text", "json"], default="text")

    # mcp-serve
    sub.add_parser("mcp-serve", help="Run MCPAudit as a strict stdio MCP JSON-RPC 2.0 server")

    # bench
    p_bench = sub.add_parser("bench", help="Run reproducible 3-baseline MCP conformance & poisoning benchmark")
    p_bench.add_argument("--seed", type=int, default=42)
    p_bench.add_argument("--cases", type=int, default=120)
    p_bench.add_argument("--export-paper-dir", type=Path, default=None)
    p_bench.add_argument("--format", choices=["markdown", "json"], default="markdown")

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "scan":
        cmd = list(args.server_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print("error: provide MCP server command after '--'", file=sys.stderr)
            return 2
        rep = audit_stdio_server(cmd, active_probes=args.active_probes, timeout_s=args.timeout)
        if args.format == "json":
            print(json.dumps(rep.to_canonical_dict(), indent=2))
        else:
            print(format_markdown(rep))
        return 0 if rep.passed else 2

    if args.command == "check-tools":
        raw = json.loads(args.tools.read_text(encoding="utf-8"))
        tools = raw.get("tools", raw) if isinstance(raw, dict) else raw
        if not isinstance(tools, list):
            print("error: tools JSON must be an array or {'tools': [...]}", file=sys.stderr)
            return 2
        findings = audit_tools_list(tools)
        if args.format == "json":
            print(json.dumps({"tools_count": len(tools), "findings": [f.to_canonical_dict() for f in findings]}, indent=2))
        else:
            if not findings:
                print(f"PASS: {len(tools)} tools inspected, 0 findings.")
            else:
                for f in findings:
                    print(f"[{f.severity.name}] {f.code} ({f.tool_name}): {f.message}")
        return 0 if not findings else 2

    if args.command == "mcp-serve":
        serve_stdio(McpAuditServer())
        return 0

    if args.command == "bench":
        report = run_benchmark(seed=args.seed, total_cases=args.cases)
        md_text = format_benchmark_markdown(report)
        if args.export_paper_dir is not None:
            export_paper_artifacts(report, md_text, args.export_paper_dir, seed=args.seed, cases=args.cases)
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            print(md_text)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
