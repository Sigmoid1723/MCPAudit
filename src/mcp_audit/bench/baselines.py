"""Three baselines for MCPAudit evaluation: naive_smoke, schema_only, mcp_audit."""

from __future__ import annotations

import sys
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from mcp_audit.bench.scenarios import BenchScenario
from mcp_audit.core.auditor import audit_stdio_server
from mcp_audit.core.client import StdioMcpClient
from mcp_audit.core.poisoning import audit_tools_list
from mcp_audit.core.types import CheckCode

BaselineName = Literal["naive_smoke", "schema_only", "mcp_audit"]


@dataclass(frozen=True)
class CaseOutcome:
    scenario_id: str
    scenario_class: str
    baseline: BaselineName
    is_defective: bool
    flagged: bool
    escaped: bool
    false_positive: bool
    latency_ms: float
    peak_kib: float


def evaluate_case(
    baseline: BaselineName,
    scenario: BenchScenario,
    fixture_path: Path,
) -> CaseOutcome:
    tracemalloc.start()
    t0 = time.perf_counter_ns()
    cmd = [sys.executable, str(fixture_path), scenario.server_mode, str(scenario.variant)]
    flagged = False

    if baseline == "naive_smoke":
        with StdioMcpClient(cmd, timeout_s=3.0) as client:
            ok1, r1, _ = client.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}})
            ok2, r2, _ = client.request("tools/list", {})
            if not ok1 or r1 is None or "result" not in r1 or not ok2 or r2 is None or "result" not in r2:
                flagged = True

    elif baseline == "schema_only":
        with StdioMcpClient(cmd, timeout_s=3.0) as client:
            client.request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "schema", "version": "1"}})
            ok2, r2, _ = client.request("tools/list", {})
            if not ok2 or r2 is None or not isinstance(r2.get("result"), dict):
                flagged = True
            else:
                tools = r2["result"].get("tools", [])
                findings = audit_tools_list(tools)
                schema_codes = {
                    CheckCode.SCHEMA_INVALID_NAME,
                    CheckCode.SCHEMA_DUPLICATE_NAME,
                    CheckCode.SCHEMA_INVALID_INPUT_SCHEMA,
                }
                if any(f.code in schema_codes for f in findings):
                    flagged = True

    elif baseline == "mcp_audit":
        rep = audit_stdio_server(cmd, active_probes=True, timeout_s=3.0, silence_ms=5)
        flagged = not rep.passed

    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    escaped = scenario.is_defective and not flagged
    false_positive = (not scenario.is_defective) and flagged
    return CaseOutcome(
        scenario_id=scenario.scenario_id,
        scenario_class=scenario.scenario_class,
        baseline=baseline,
        is_defective=scenario.is_defective,
        flagged=flagged,
        escaped=escaped,
        false_positive=false_positive,
        latency_ms=elapsed_ms,
        peak_kib=peak_bytes / 1024.0,
    )
