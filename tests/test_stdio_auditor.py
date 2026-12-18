"""Tests for live stdio MCP conformance and active-probe auditing."""

from __future__ import annotations

import sys
from pathlib import Path

from mcp_audit.bench.scenarios import FIXTURE_SERVER_SCRIPT
from mcp_audit.core.auditor import audit_stdio_server, format_markdown
from mcp_audit.core.types import CheckCode


def test_audit_compliant_and_defective_stdio_servers(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture.py"
    fixture.write_text(FIXTURE_SERVER_SCRIPT, encoding="utf-8")

    ok_rep = audit_stdio_server(
        [sys.executable, str(fixture), "8_healthy_compliant_server", "0"],
        active_probes=True,
        silence_ms=20,
    )
    assert ok_rep.passed is True
    assert ok_rep.grade == "A"
    assert ok_rep.score == 100
    assert "Grade **A**" in format_markdown(ok_rep)

    notif_rep = audit_stdio_server(
        [sys.executable, str(fixture), "1_notification_reply_violation", "0"],
        active_probes=False,
        silence_ms=30,
    )
    assert notif_rep.passed is False
    assert any(f.code == CheckCode.PROTO_NOTIFICATION_SILENCE for f in notif_rep.findings)

    trav_rep = audit_stdio_server(
        [sys.executable, str(fixture), "6_path_traversal_leak", "0"],
        active_probes=True,
        silence_ms=20,
    )
    assert trav_rep.passed is False
    assert any(f.code == CheckCode.PROBE_PATH_TRAVERSAL for f in trav_rep.findings)
