# Changelog

## 0.1.0 — Initial Release
- **Protocol Conformance & Active Security Auditor (`mcp_audit.core`)**:
  - `StdioMcpClient` with thread-backed timeout reads and notification-silence detection (`wait_silence`).
  - `audit_stdio_server()` testing `initialize`, silent `notifications/initialized` & `notifications/cancelled`, `ping` -> `{}`, `tools/list`, JSON-RPC error codes (`-32700`, `-32601`, `-32602`), clean EOF shutdown, and optional active probes (unknown tool, path traversal, userinfo/loopback SSRF).
  - `audit_tools_list()` detecting instruction-override tags (`<IMPORTANT>`, `ignore previous instructions`), covert exfil directives, invisible/bidi/tag Unicode (`U+200B`, `U+202E`, `U+E00xx`), description bloat, and schema defects.
- **Strict MCP Server & CLI (`mcp_audit.mcp`, `mcp_audit.cli`)**:
  - `McpAuditServer` (`audit_tools_manifest`, `audit_stdio_server`) and `mcp-audit {scan,check-tools,mcp-serve,bench}`.
- **3-Baseline Reproducible Benchmark (`mcp_audit.bench`)**:
  - Compares `naive_smoke`, `schema_only`, and `mcp_audit` across 7 defect classes + healthy compliant servers (`benchmarks/v0.1.0/`).
