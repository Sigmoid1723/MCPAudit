# MCPAudit Launch Playbook

1. **PyPI Trusted Publishing** (`pypi.org/manage/account/publishing/`):
   - Project: `mcp-probe-audit` | Owner: `Sigmoid1723` | Repo: `MCPAudit` | Workflow: `publish.yml` | Environment: `pypi`
2. **Official MCP Registry**:
   - `README.md` includes `<!-- mcp-name: io.github.Sigmoid1723/mcp-audit -->`.
   - Publish `mcp-probe-audit` `0.1.0` to PyPI first, then run `mcp-publisher validate server.json && mcp-publisher publish`.
