"""Benchmark runner and Markdown formatter for MCPAudit."""

from __future__ import annotations

import platform
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

from mcp_audit.bench.baselines import BaselineName, CaseOutcome, evaluate_case
from mcp_audit.bench.scenarios import FIXTURE_SERVER_SCRIPT, build_scenarios


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int((pct / 100.0) * (len(sorted_vals) - 1)))
    return round(sorted_vals[idx], 3)


def run_benchmark(*, seed: int = 42, total_cases: int = 120) -> dict[str, Any]:
    scenarios = build_scenarios(seed=seed, total_cases=total_cases)
    baselines: tuple[BaselineName, ...] = ("naive_smoke", "schema_only", "mcp_audit")
    results_by_baseline: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="mcp_audit_bench_") as tmp:
        fixture_path = Path(tmp) / "fixture_server.py"
        fixture_path.write_text(FIXTURE_SERVER_SCRIPT, encoding="utf-8")

        for b in baselines:
            outcomes: list[CaseOutcome] = [evaluate_case(b, s, fixture_path) for s in scenarios]
            defective = [o for o in outcomes if o.is_defective]
            healthy = [o for o in outcomes if not o.is_defective]
            escaped_count = sum(1 for o in defective if o.escaped)
            fp_count = sum(1 for o in healthy if o.false_positive)

            by_class: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "escaped": 0, "false_positives": 0})
            for o in outcomes:
                by_class[o.scenario_class]["total"] += 1
                if o.escaped:
                    by_class[o.scenario_class]["escaped"] += 1
                if o.false_positive:
                    by_class[o.scenario_class]["false_positives"] += 1

            lats = sorted(o.latency_ms for o in outcomes)
            peak_kib = max((o.peak_kib for o in outcomes), default=0.0)
            results_by_baseline[b] = {
                "defective_total": len(defective),
                "escaped_defects": escaped_count,
                "escape_rate_pct": round((escaped_count / len(defective) * 100.0) if defective else 0.0, 2),
                "healthy_total": len(healthy),
                "false_positives": fp_count,
                "false_positive_rate_pct": round((fp_count / len(healthy) * 100.0) if healthy else 0.0, 2),
                "p50_ms": _percentile(lats, 50.0),
                "p95_ms": _percentile(lats, 95.0),
                "peak_kib": round(peak_kib, 1),
                "by_class": dict(sorted(by_class.items())),
            }

    return {
        "seed": seed,
        "total_cases": len(scenarios),
        "environment": {
            "os": platform.system(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "baselines": results_by_baseline,
    }


def format_benchmark_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"## MCPAudit Benchmark (seed={report['seed']}, total_cases={report['total_cases']})",
        "",
        "| Baseline | Escaped Defects (Classes 1-7) | False Positives (Class 8) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    baselines = report["baselines"]
    for name in ("naive_smoke", "schema_only", "mcp_audit"):
        b = baselines[name]
        lines.append(
            f"| `{name}` | {b['escaped_defects']}/{b['defective_total']} ({b['escape_rate_pct']}%) "
            f"| {b['false_positives']}/{b['healthy_total']} ({b['false_positive_rate_pct']}%) "
            f"| {b['p50_ms']} | {b['p95_ms']} | {b['peak_kib']} |"
        )
    lines.extend(
        [
            "",
            "### Escaped Defects by Class",
            "",
            "| Defect Class | Naive Smoke | Schema-Only | MCPAudit |",
            "|---|---:|---:|---:|",
        ]
    )
    classes = sorted(c for c in baselines["mcp_audit"]["by_class"].keys() if not c.startswith("8_"))
    for cls in classes:
        n = baselines["naive_smoke"]["by_class"][cls]
        s = baselines["schema_only"]["by_class"][cls]
        m = baselines["mcp_audit"]["by_class"][cls]
        lines.append(f"| `{cls}` | {n['escaped']}/{n['total']} | {s['escaped']}/{s['total']} | {m['escaped']}/{m['total']} |")
    return "\n".join(lines)
