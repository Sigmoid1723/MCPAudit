# MCPAudit Architecture

1. **Thread-Backed Stdio Client (`core/client.py`):** Isolates `subprocess.Popen` stdout/stderr reading into daemon threads + `queue.Queue` so hung or non-conforming servers time out deterministically and notification silence can be measured accurately.
2. **Tool-Poisoning Scanner (`core/poisoning.py`):** Walks every string in `tools/list` for instruction-override tags, exfiltration directives, invisible/bidi/tag Unicode (`U+200B..U+2069`, `U+E0000..U+E007F`), description bloat, and schema conformance.
3. **Conformance & Probe Engine (`core/auditor.py`):** Executes the 9-step protocol & security battery and computes a deterministic `0-100` score and `A-F` grade.
4. **Strict MCP Server (`mcp/server.py`):** Exposes `audit_tools_manifest` and `audit_stdio_server` over strict JSON-RPC 2.0 stdio.
