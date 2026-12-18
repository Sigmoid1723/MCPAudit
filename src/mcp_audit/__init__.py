"""MCPAudit: Zero-dependency deterministic conformance and security auditor for MCP servers."""

from mcp_audit.core.auditor import audit_stdio_server, format_markdown
from mcp_audit.core.poisoning import audit_tools_list
from mcp_audit.core.types import (
    AuditFinding,
    AuditReport,
    CheckCode,
    CheckResult,
    Severity,
)
from mcp_audit.mcp.server import McpAuditServer, serve_stdio

__version__ = "0.1.0"

__all__ = [
    "AuditFinding",
    "AuditReport",
    "CheckCode",
    "CheckResult",
    "McpAuditServer",
    "Severity",
    "__version__",
    "audit_stdio_server",
    "audit_tools_list",
    "format_markdown",
    "serve_stdio",
]
