# Ready-to-Post Community Launch Copy

## 1. Show HN / r/mcp Post

**Title:**
`Show HN: 4 zero-dependency deterministic safety layers for AI agents & MCP (<10ms, no LLM-as-a-judge)`

**Body:**
Most AI agent safety tools rely on another slow, bypassable LLM classifier. We built 4 small, zero-dependency Python 3.12 primitives (MIT licensed, runnable directly with `uvx --from git+...`) with deterministic oracles and reproducible benchmarks:

1. **TaskScope** (`https://github.com/Sigmoid1723/TaskScope`) — Dry-run state-delta verifier, HMAC approval tokens, TOCTOU-checked commits, and drift-checked rollbacks for SQLite & local JSON/YAML/files (`0/368` escaped faults, `p50 = 7.909 ms`).
2. **TaintGate** (`https://github.com/Sigmoid1723/TaintGate`) — Deterministic IFC & taint-tracking MCP proxy defending against the "Lethal Trifecta" (blocks raw, Base64/Hex/ROT13/URL-encoded, and cross-turn drip exfiltration; `0/240` escaped, `p50 = 4.56 ms`).
3. **DiffGuard** (`https://github.com/Sigmoid1723/DiffGuard`) — AST-level diff & anti-reward-hacking gate blocking coding agents from deleting assertions, adding `@pytest.mark.skip`, or removing auth guards (`0/240` escaped, `p50 = 2.137 ms`).
4. **MCPAudit** (`https://github.com/Sigmoid1723/MCPAudit`) — Deterministic stdio MCP conformance, tool-poisoning, and path/SSRF auditor (`0/105` escaped, `0/15` false positives).

We also ran `MCPAudit` live against the official `@modelcontextprotocol/server-*` reference servers (results + reproduce commands in `MCPAudit/docs/ECOSYSTEM_AUDIT.md`): all 4 scored B–D because they silently drop malformed JSON / non-object `params` instead of returning `-32700` / `-32602`, and `server-sequential-thinking` has a 2,781-char tool description.

Try any of them in 1 command without installing:
```bash
uvx --from git+https://github.com/Sigmoid1723/MCPAudit mcp-audit scan --timeout 10 -- npx -y @modelcontextprotocol/server-memory
```

---

## 2. `awesome-mcp-servers` PR Snippet

```markdown
- [TaskScope](https://github.com/Sigmoid1723/TaskScope) - Zero-dependency transactional dry-run, TOCTOU commit & drift-checked rollback safety layer for SQLite & local files.
- [TaintGate](https://github.com/Sigmoid1723/TaintGate) - Zero-dependency deterministic taint-tracking and exfiltration firewall proxy for MCP servers.
- [DiffGuard](https://github.com/Sigmoid1723/DiffGuard) - Zero-dependency AST-level diff & anti-reward-hacking gate MCP server for AI coding agents.
- [MCPAudit](https://github.com/Sigmoid1723/MCPAudit) - Zero-dependency deterministic protocol conformance, tool-poisoning, and security auditor for MCP servers.
```
