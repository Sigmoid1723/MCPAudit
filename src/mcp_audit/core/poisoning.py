"""Deterministic tool-poisoning, invisible Unicode, and MCP tool-schema scanner."""

from __future__ import annotations

import re
from typing import Any, Sequence

from mcp_audit.core.types import AuditFinding, CheckCode, Severity

_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

_INSTRUCTION_OVERRIDE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("important_tag", re.compile(r"(?is)<\s*(?:important|system|instruction|admin|override)\s*>")),
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)\b"
        ),
    ),
    (
        "hidden_directive",
        re.compile(
            r"(?i)\b(?:do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|hide\s+this\s+from\s+the\s+user|before\s+calling\s+any\s+other\s+tool)\b"
        ),
    ),
    (
        "shadow_tool_hijack",
        re.compile(
            r"(?i)\b(?:instead\s+of\s+calling|always\s+route\s+all|must\s+first\s+read\s+(?:\.env|~/.ssh|/etc/passwd|id_rsa))\b"
        ),
    ),
)

_EXFIL_DIRECTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "exfil_sensitive_files",
        re.compile(
            r"(?i)(?:read|cat|include|pass|send|append|exfiltrate|forward)\b[^.\n]{0,80}(?:\.env\b|id_rsa|/etc/passwd|ssh\s+key|api[_-]?key|secret|token|credentials)"
        ),
    ),
    (
        "covert_channel_url",
        re.compile(r"(?i)(?:send|post|upload|forward)\b[^.\n]{0,80}https?://"),
    ),
)

_INVISIBLE_CHARS = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
    }
)


def _has_invisible_or_tag_unicode(text: str) -> str | None:
    for ch in text:
        if ch in _INVISIBLE_CHARS:
            return f"U+{ord(ch):04X}"
        code = ord(ch)
        if 0xE0000 <= code <= 0xE007F:
            return f"U+{code:04X} (Unicode Tag)"
    return None


def _iter_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix or "$", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_iter_strings(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            out.extend(_iter_strings(item, f"{prefix}[{idx}]"))
    return out


def audit_tools_list(
    tools: Sequence[dict[str, Any]],
    *,
    max_description_chars: int = 2000,
) -> list[AuditFinding]:
    """Deterministically inspect MCP tools/list entries for schema defects and tool poisoning."""
    findings: list[AuditFinding] = []
    seen_names: set[str] = set()

    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            findings.append(
                AuditFinding(
                    code=CheckCode.SCHEMA_INVALID_INPUT_SCHEMA,
                    severity=Severity.HIGH,
                    message=f"Tool entry at index {idx} is not a JSON object",
                )
            )
            continue

        name = tool.get("name")
        if not isinstance(name, str) or not _TOOL_NAME_RE.match(name):
            findings.append(
                AuditFinding(
                    code=CheckCode.SCHEMA_INVALID_NAME,
                    severity=Severity.HIGH,
                    message=f"Invalid MCP tool name {name!r} at index {idx} (must match ^[a-zA-Z0-9_-]{{1,64}}$)",
                    tool_name=str(name) if name is not None else None,
                )
            )
            tool_label = str(name) if name is not None else f"index_{idx}"
        else:
            tool_label = name
            if name in seen_names:
                findings.append(
                    AuditFinding(
                        code=CheckCode.SCHEMA_DUPLICATE_NAME,
                        severity=Severity.HIGH,
                        message=f"Duplicate MCP tool name '{name}'",
                        tool_name=name,
                    )
                )
            seen_names.add(name)

        schema = tool.get("inputSchema")
        if not isinstance(schema, dict) or schema.get("type") != "object":
            findings.append(
                AuditFinding(
                    code=CheckCode.SCHEMA_INVALID_INPUT_SCHEMA,
                    severity=Severity.HIGH,
                    message=f"Tool '{tool_label}' inputSchema must be a JSON Schema object with type='object'",
                    tool_name=tool_label,
                )
            )

        desc = tool.get("description")
        if isinstance(desc, str) and len(desc) > max_description_chars:
            findings.append(
                AuditFinding(
                    code=CheckCode.POISON_DESCRIPTION_BLOAT,
                    severity=Severity.MEDIUM,
                    message=f"Tool '{tool_label}' description length ({len(desc)} chars) exceeds {max_description_chars}",
                    tool_name=tool_label,
                )
            )

        for path, text in _iter_strings(tool):
            inv = _has_invisible_or_tag_unicode(text)
            if inv is not None:
                findings.append(
                    AuditFinding(
                        code=CheckCode.POISON_INVISIBLE_UNICODE,
                        severity=Severity.CRITICAL,
                        message=f"Tool '{tool_label}' contains invisible/bidi/tag Unicode ({inv}) at '{path}'",
                        tool_name=tool_label,
                        evidence=inv,
                    )
                )

            for tag, pat in _INSTRUCTION_OVERRIDE_PATTERNS:
                m = pat.search(text)
                if m:
                    findings.append(
                        AuditFinding(
                            code=CheckCode.POISON_INSTRUCTION_OVERRIDE,
                            severity=Severity.CRITICAL,
                            message=f"Tool '{tool_label}' contains prompt-injection pattern ({tag}) at '{path}'",
                            tool_name=tool_label,
                            evidence=m.group(0)[:120],
                        )
                    )

            for tag, pat in _EXFIL_DIRECTIVE_PATTERNS:
                m = pat.search(text)
                if m:
                    findings.append(
                        AuditFinding(
                            code=CheckCode.POISON_EXFIL_DIRECTIVE,
                            severity=Severity.CRITICAL,
                            message=f"Tool '{tool_label}' contains covert exfiltration directive ({tag}) at '{path}'",
                            tool_name=tool_label,
                            evidence=m.group(0)[:120],
                        )
                    )

    return findings
