---
name: mcp-audit
description: Audit any MCP stdio server or tools/list manifest for JSON-RPC 2.0 conformance, tool poisoning, invisible Unicode smuggling, and path/SSRF vulnerabilities using MCPAudit.
---

# MCPAudit Skill

Run **MCPAudit** before trusting or integrating a community MCP server:

```bash
uvx mcp-audit scan --active-probes -- <server-command>
uvx mcp-audit check-tools --tools tools.json
```

Only integrate servers scoring **Grade A/B (`passed: true`)** with zero `CRITICAL`/`HIGH` findings.
