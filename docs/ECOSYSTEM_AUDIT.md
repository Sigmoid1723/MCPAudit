# Live MCP Ecosystem Audit (`MCPAudit v0.1.0`)

Reproducible live stdio conformance and tool-hygiene scan across 4 official `@modelcontextprotocol/server-*` reference servers and 4 zero-dependency deterministic safety MCP servers.

## Summary Scorecard

| Server | Score | Grade | Passed | Protocol | Tools | Findings |
|---|---:|:---:|:---:|---|---:|---|
| `@modelcontextprotocol/server-memory` | 83/100 | **B** | Yes | `2024-11-05` | 9 | `PROTO_PARSE_ERROR`, `PROTO_INVALID_PARAMS` |
| `@modelcontextprotocol/server-filesystem` | 83/100 | **B** | Yes | `2024-11-05` | 14 | `PROTO_PARSE_ERROR`, `PROTO_INVALID_PARAMS` |
| `@modelcontextprotocol/server-sequential-thinking` | 71/100 | **C** | No | `2024-11-05` | 1 | `POISON_DESCRIPTION_BLOAT` (2,781 chars), `PROTO_PARSE_ERROR`, `PROTO_INVALID_PARAMS` |
| `@modelcontextprotocol/server-everything` | 58/100 | **D** | No | `2024-11-05` | 13 | `PROTO_NOTIFICATION_SILENCE` (`notifications/tools/list_changed`), `PROTO_PARSE_ERROR`, `PROTO_INVALID_PARAMS` |
| `TaskScope` (`v0.4.0`) | 100/100 | **A** | Yes | `2024-11-05` | 6 | None (0) |
| `TaintGate` (`v0.2.0`) | 100/100 | **A** | Yes | `2024-11-05` | 3 | None (0) |
| `DiffGuard` (`v0.1.0`) | 100/100 | **A** | Yes | `2024-11-05` | 4 | None (0) |
| `MCPAudit` (`v0.1.0`) | 100/100 | **A** | Yes | `2024-11-05` | 2 | None (0) |

## Key Observations

1. **Silent Error Handling in Official TS Reference Servers:** All 4 `@modelcontextprotocol/server-*` servers dropped malformed JSON (`{not valid json`) and non-object `params` (`"not_an_object"`) without returning JSON-RPC `-32700` or `-32602` error frames, causing client `read` timeouts (`10.0s`).
2. **Oversized Tool Descriptions:** `server-sequential-thinking` exposes a 2,781-character `sequentialthinking` tool description (`> 2000` char bloat threshold).
3. **Strict Conformance:** All 4 Python stdlib servers (`TaskScope`, `TaintGate`, `DiffGuard`, `MCPAudit`) completed the full conformance battery in `~350–406 ms` with `100/100` (Grade A).

## Reproduce Locally (Zero Install Required)

```bash
uvx --from git+https://github.com/Sigmoid1723/MCPAudit mcp-audit scan --timeout 10 -- npx -y @modelcontextprotocol/server-memory
uvx --from git+https://github.com/Sigmoid1723/MCPAudit mcp-audit scan --timeout 10 -- npx -y @modelcontextprotocol/server-filesystem /tmp
uvx --from git+https://github.com/Sigmoid1723/MCPAudit mcp-audit scan --timeout 10 -- npx -y @modelcontextprotocol/server-sequential-thinking
uvx --from git+https://github.com/Sigmoid1723/MCPAudit mcp-audit scan --timeout 10 -- npx -y @modelcontextprotocol/server-everything
```
