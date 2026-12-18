# Security Model & Safe Probing

- **Read-Only & Non-Destructive by Default:** Without `--active-probes`, `mcp-audit scan` only performs protocol handshake, error-code, and `tools/list` inspection.
- **Safe Active Probes (`--active-probes`):** Sends benign non-mutating boundary probes (`../../../etc/passwd` read path, `https://example.com@127.0.0.1/secret` URL) only to tools whose schema declares matching `path`/`url` parameters.
- **Zero Third-Party Dependencies:** Python 3.12+ stdlib only, minimizing supply-chain attack surface.
