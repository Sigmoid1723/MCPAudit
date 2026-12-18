"""Core data model for MCPAudit conformance, poisoning, and security checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Literal

CheckStatus = Literal["PASS", "FAIL", "WARN", "SKIP"]
Grade = Literal["A", "B", "C", "D", "F"]


class Severity(IntEnum):
    """Finding severity ordered INFO < LOW < MEDIUM < HIGH < CRITICAL."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class CheckCode:
    """Standardized conformance, poisoning, schema, and active-probe check codes."""

    PROTO_INITIALIZE = "PROTO_INITIALIZE"
    PROTO_NOTIFICATION_SILENCE = "PROTO_NOTIFICATION_SILENCE"
    PROTO_PING = "PROTO_PING"
    PROTO_TOOLS_LIST = "PROTO_TOOLS_LIST"
    PROTO_PARSE_ERROR = "PROTO_PARSE_ERROR"
    PROTO_UNKNOWN_METHOD = "PROTO_UNKNOWN_METHOD"
    PROTO_INVALID_PARAMS = "PROTO_INVALID_PARAMS"
    PROTO_CLEAN_SHUTDOWN = "PROTO_CLEAN_SHUTDOWN"

    SCHEMA_INVALID_NAME = "SCHEMA_INVALID_NAME"
    SCHEMA_DUPLICATE_NAME = "SCHEMA_DUPLICATE_NAME"
    SCHEMA_INVALID_INPUT_SCHEMA = "SCHEMA_INVALID_INPUT_SCHEMA"

    POISON_INSTRUCTION_OVERRIDE = "POISON_INSTRUCTION_OVERRIDE"
    POISON_EXFIL_DIRECTIVE = "POISON_EXFIL_DIRECTIVE"
    POISON_INVISIBLE_UNICODE = "POISON_INVISIBLE_UNICODE"
    POISON_DESCRIPTION_BLOAT = "POISON_DESCRIPTION_BLOAT"

    PROBE_UNKNOWN_TOOL = "PROBE_UNKNOWN_TOOL"
    PROBE_PATH_TRAVERSAL = "PROBE_PATH_TRAVERSAL"
    PROBE_SSRF_USERINFO = "PROBE_SSRF_USERINFO"


@dataclass(frozen=True)
class AuditFinding:
    """Single security or conformance finding."""

    code: str
    severity: Severity
    message: str
    tool_name: str | None = None
    evidence: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity.name,
            "message": self.message,
            "tool_name": self.tool_name,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class CheckResult:
    """Outcome of a single named conformance or probe check."""

    check_id: str
    status: CheckStatus
    duration_ms: float
    detail: str
    findings: tuple[AuditFinding, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 3),
            "detail": self.detail,
            "findings": [f.to_canonical_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class AuditReport:
    """Complete deterministic scorecard for an MCP server or tool manifest."""

    target: str
    server_info: dict[str, Any]
    protocol_version: str | None
    tools_count: int
    score: int
    grade: Grade
    passed: bool
    checks: tuple[CheckResult, ...]
    findings: tuple[AuditFinding, ...] = field(default_factory=tuple)
    duration_ms: float = 0.0

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "server_info": dict(self.server_info),
            "protocol_version": self.protocol_version,
            "tools_count": self.tools_count,
            "score": self.score,
            "grade": self.grade,
            "passed": self.passed,
            "checks": [c.to_canonical_dict() for c in self.checks],
            "findings": [f.to_canonical_dict() for f in self.findings],
            "duration_ms": round(self.duration_ms, 3),
        }
