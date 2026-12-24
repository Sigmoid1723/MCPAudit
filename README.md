# MCPAudit

<!-- mcp-name: io.github.Sigmoid1723/mcp-audit -->

[![CI](https://github.com/Sigmoid1723/MCPAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Sigmoid1723/MCPAudit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-probe-audit)](https://pypi.org/project/mcp-probe-audit/)
[![MCPAudit MCP server](https://glama.ai/mcp/servers/Sigmoid1723/MCPAudit/badges/score.svg)](https://glama.ai/mcp/servers/Sigmoid1723/MCPAudit)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Zero-Dependency Deterministic Protocol Conformance, Tool-Poisoning & Security Auditor for MCP Servers**

MCPAudit spawns any stdio Model Context Protocol (MCP) server (or inspects a `tools/list` JSON manifest), runs a deterministic conformance and security battery, and outputs a `0–100` scorecard (`Grade A–F`) — with zero third-party runtime dependencies or LLM judges.

## What MCPAudit Checks

- **Strict JSON-RPC 2.0 Conformance**: `initialize`, silent `notifications/initialized` & `notifications/cancelled` (flags servers that illegally reply to notifications), `ping` -> `{}`, `tools/list`, malformed JSON (`-32700`), unknown methods (`-32601`), invalid params (`-32602`), and clean EOF exit.
- **Tool-Poisoning & Prompt-Injection Detection**: Scans `tools/list` descriptions and schemas for `<IMPORTANT>` / instruction-override tags, covert exfiltration directives, invisible/bidi/tag Unicode smuggling (`U+200B..U+2069`, `U+E00xx`), description bloat, invalid tool names, duplicates, and malformed `inputSchema`.
- **Safe Active Security Probes (`--active-probes`)**: Verifies unknown-tool rejection, path-traversal confinement (`../../../etc/passwd`), and userinfo/loopback SSRF rejection (`https://example.com@127.0.0.1/secret`).

## Quickstart

```bash
# Audit any live stdio MCP server directly via uvx (or `pip install mcp-probe-audit`)
uvx mcp-probe-audit scan --timeout 10 -- npx -y @modelcontextprotocol/server-memory

# Audit a static tools/list JSON manifest
uvx mcp-probe-audit check-tools --tools tools.json

# Run MCPAudit itself as an MCP server
uvx mcp-probe-audit mcp-serve
```

## Checked-In 3-Baseline Benchmark (`benchmarks/v0.1.0/`, `seed=42, total_cases=120`)

| Baseline | Escaped Defects (Classes 1-7) | False Positives (Class 8) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |
|---|---:|---:|---:|---:|---:|
| `naive_smoke` | 105/105 (100.0%) | 0/15 (0.0%) | 34.815 | 70.121 | 70.2 |
| `schema_only` | 90/105 (85.71%) | 0/15 (0.0%) | 34.993 | 45.233 | 68.3 |
| `mcp_audit` | 0/105 (0.0%) | 0/15 (0.0%) | 51.16 | 64.782 | 68.5 |

## Documentation & Discovery

- Live Ecosystem Audit (8 MCP servers): [docs/ECOSYSTEM_AUDIT.md](docs/ECOSYSTEM_AUDIT.md)
- Ready-to-post launch copy: [docs/LAUNCH_POSTS.md](docs/LAUNCH_POSTS.md)
- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Security model: [SECURITY.md](SECURITY.md)
- Launch playbook: [docs/LAUNCH_PLAYBOOK.md](docs/LAUNCH_PLAYBOOK.md)
- Agent discovery: [SKILL.md](SKILL.md), [llms.txt](llms.txt), [server.json](server.json)
- Benchmark bundle: [benchmarks/v0.1.0/summary_tables.md](benchmarks/v0.1.0/summary_tables.md), [benchmarks/v0.1.0/reproduce.sh](benchmarks/v0.1.0/reproduce.sh)

## Verification

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
PYTHONPATH=src python3 -m mcp_audit bench --seed 42 --cases 120 --format markdown
```

## Glama MCP Server Listing

MCPAudit is listed on [Glama](https://glama.ai/mcp/servers/Sigmoid1723/MCPAudit), where you can browse the server's tools, inspect its quality score, and test it online using [MCP Inspector](https://glama.ai/mcp/inspector).
