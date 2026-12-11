"""Aggregate deterministic acceptance checks and JSON report generation."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .model import ErrorCode, GuardLimits, RequestState
from .scenarios import (
    run_chaos_suite,
    run_incident,
    run_memory_probe,
    run_performance_scenarios,
)


def _check(name: str, passed: bool, detail: Any) -> dict[str, Any]:
    return {"name": name, "passed": bool(passed), "detail": detail}


def _record_state(record: Any) -> str:
    return str(record.state)


def run_acceptance(
    *,
    quick: bool = False,
    report_path: str | Path | None = None,
    seed: int = 81727,
) -> dict[str, Any]:
    started = time.perf_counter()
    limits = GuardLimits()
    incident = run_incident(seed=seed)
    chaos = run_chaos_suite(seed=seed, episodes=24 if quick else 80)
    performance = run_performance_scenarios(quick=quick)
    memory = run_memory_probe()

    checks: list[dict[str, Any]] = []
    incident_summary = incident.summary()
    invariant = incident.invariant

    checks.append(
        _check(
            "compound incident has zero identity/invariant violations",
            invariant.ok,
            invariant.snapshot(),
        )
    )
    checks.append(
        _check(
            "fault convergence within 2 seconds",
            incident.recovery_window_s <= limits.recovery_limit_s,
            {
                "recovery_window_s": incident.recovery_window_s,
                "limit_s": limits.recovery_limit_s,
                "final_sweep_s": incident.final_sweep_s,
            },
        )
    )

    named = incident.named
    outcome_assertions = [
        ("a-cancel", RequestState.CANCELED, ErrorCode.STREAM_CANCELED),
        ("a-old-reuse", RequestState.CANCELED, ErrorCode.STREAM_CANCELED),
        ("a-cap", RequestState.FAILED, ErrorCode.MISSING_TABLE_ENTRY),
        ("a-restart", RequestState.FAILED, ErrorCode.QPACK_RESTART),
        ("a-orphan", RequestState.FAILED, ErrorCode.RECOVERY_DEADLINE),
        ("a-reused-id", RequestState.COMPLETED, None),
        ("a-newgen", RequestState.COMPLETED, None),
        ("a-after-restart", RequestState.COMPLETED, None),
        ("a-migrate", RequestState.COMPLETED, None),
        ("a-complete", RequestState.COMPLETED, None),
        ("a-prefault", RequestState.COMPLETED, None),
    ]
    outcome_details: dict[str, dict[str, Any]] = {}
    outcomes_ok = True
    for key, expected_state, expected_error in outcome_assertions:
        record = named[key]
        actual_state = _record_state(record)
        state_ok = actual_state == expected_state
        error_ok = expected_error is None or record.error_code == expected_error
        if key == "a-reused-id":
            state_ok = state_ok and record.envelope.occupancy_epoch == 1
        if key in {"a-reused-id", "a-newgen", "a-after-restart", "a-migrate",
                   "a-complete", "a-prefault"}:
            state_ok = state_ok and record.response is not None
            state_ok = state_ok and record.response.headers.core_tuple() == (
                record.envelope.headers.core_tuple()
            )
        ok = state_ok and error_ok
        outcomes_ok = outcomes_ok and ok
        outcome_details[key] = {
            "state": actual_state,
            "expected_state": expected_state,
            "error_code": record.error_code,
            "expected_error_code": expected_error,
            "occupancy_epoch": record.envelope.occupancy_epoch,
            "migration_generation": record.envelope.migration_generation,
            "completed_identity_matches": bool(
                record.response is not None
                and record.response.headers.core_tuple()
                == record.envelope.headers.core_tuple()
            ),
        }
    checks.append(
        _check(
            "cancel/reuse/restart/capacity/deadline outcomes are explicit",
            outcomes_ok,
            outcome_details,
        )
    )

    checks.append(
        _check(
            "unmigrated tenant B requests remain complete and consistent",
            incident.unaffected_b_completed == 4,
            {
                "completed_consistent": incident.unaffected_b_completed,
                "expected": 4,
            },
        )
    )
    checks.append(
        _check(
            "legacy unsafe replay reproduces every incident symptom",
            incident.legacy.all_symptoms_reproduced,
            {
                "symptoms": incident.legacy.symptoms,
                "evidence_count": len(incident.legacy.evidence),
            },
        )
    )
    checks.append(
        _check(
            "randomized chaos episodes all converge safely",
            chaos["failed"] == 0
            and chaos["success_rate"] == 1.0
            and chaos["recovery_max_s"] <= limits.recovery_limit_s,
            {
                "episodes": chaos["episodes"],
                "passed": chaos["passed"],
                "failed": chaos["failed"],
                "success_rate": chaos["success_rate"],
                "recovery_max_s": chaos["recovery_max_s"],
                "recovery_p95_s": chaos["recovery_p95_s"],
            },
        )
    )
    checks.append(
        _check(
            "normal throughput is at least 80% of baseline",
            performance["within_budget"]
            and performance["report"]["worst_throughput_ratio"]
            >= limits.throughput_floor,
            {
                "median_ratio": performance["report"]["median_throughput_ratio"],
                "worst_ratio": performance["report"]["worst_throughput_ratio"],
                "floor": limits.throughput_floor,
                "real_throughput_rps": performance["report"]["real_probe"].get(
                    "real_throughput_rps"
                ),
            },
        )
    )
    checks.append(
        _check(
            "P99 latency increase is at most 10%",
            performance["within_budget"]
            and performance["report"]["worst_p99_ratio"]
            <= 1.0 + limits.p99_increase_limit,
            {
                "median_ratio": performance["report"]["median_p99_ratio"],
                "worst_ratio": performance["report"]["worst_p99_ratio"],
                "limit_ratio": 1.0 + limits.p99_increase_limit,
                "median_baseline_p99_s": performance["report"][
                    "baseline_p99_seconds"
                ],
                "median_guarded_p99_s": performance["report"][
                    "guarded_p99_seconds"
                ],
            },
        )
    )
    checks.append(
        _check("all state tables enforce real memory caps", memory["ok"], memory)
    )
    checks.append(
        _check(
            "delayed identity attacks are rejected without completing requests",
            incident.guard.counters.get("backend_identity_rejected", 0) >= 1
            and incident.guard.counters.get("reject.stale_migration_generation", 0) >= 1
            and incident.guard.counters.get("reject.stale_goaway_generation", 0) >= 1
            and incident.guard.counters.get("reject.stale_settings_capacity", 0) >= 1,
            incident.guard.counter_snapshot(),
        )
    )

    passed = all(check["passed"] for check in checks)
    report: dict[str, Any] = {
        "tool": "http3-qpack-dynamic-table-validator",
        "version": "1.0.0",
        "seed": seed,
        "quick": quick,
        "passed": passed,
        "duration_s": time.perf_counter() - started,
        "gates": {
            "recovery_limit_s": limits.recovery_limit_s,
            "throughput_floor": limits.throughput_floor,
            "p99_increase_limit": limits.p99_increase_limit,
        },
        "checks": checks,
        "incident": incident_summary,
        "chaos": {
            key: value
            for key, value in chaos.items()
            if key not in {"episodes_detail", "failures"}
        },
        "chaos_failures": chaos["failures"],
        "performance": performance,
        "memory_probe": {
            key: value for key, value in memory.items() if key != "memory_snapshot"
        },
        "memory_snapshot": memory["memory_snapshot"],
    }

    if report_path is None:
        report_path = Path(__file__).resolve().parent.parent / "artifacts" / (
            "http3-qpack-guard-report.json"
        )
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    return report


def print_summary(report: dict[str, Any]) -> None:
    print("HTTP/3 QPACK 动态表与租户代次隔离校验器")
    print("=" * 72)
    for check in report["checks"]:
        marker = "[PASS]" if check["passed"] else "[FAIL]"
        print(f"{marker} {check['name']}")
        detail = check["detail"]
        if isinstance(detail, dict):
            compact = {
                key: value
                for key, value in detail.items()
                if key in {
                    "recovery_window_s",
                    "limit_s",
                    "episodes",
                    "passed",
                    "failed",
                    "success_rate",
                    "recovery_max_s",
                    "median_ratio",
                    "worst_ratio",
                    "floor",
                    "limit_ratio",
                    "completed_consistent",
                    "expected",
                    "symptoms",
                    "ok",
                    "table_entry_too_large_rejected",
                    "oversized_settings_rejected",
                    "request_registry_cap_enforced",
                    "generic_registry_cap_enforced",
                    "real_throughput_rps",
                }
            }
            if compact:
                print(f"       {json.dumps(compact, ensure_ascii=False, sort_keys=True)}")
    print("=" * 72)
    print(f"报告: {report.get('report_path', 'artifacts/http3-qpack-guard-report.json')}")
    print("结果:", "PASS" if report["passed"] else "FAIL")
