"""Post-run invariant verification for guarded simulations."""

from __future__ import annotations

from dataclasses import dataclass, field

from .guard import FleetGuard
from .model import Rejection, RequestState


@dataclass
class InvariantReport:
    checks_run: int = 0
    violations: list[Rejection] = field(default_factory=list)
    completed: int = 0
    failed: int = 0
    canceled: int = 0
    pending: int = 0

    @property
    def ok(self) -> bool:
        return not self.violations

    def snapshot(self) -> dict[str, object]:
        return {
            "checks_run": self.checks_run,
            "violation_count": len(self.violations),
            "violations": [
                {
                    "code": item.code,
                    "detail": item.detail,
                    "at": item.at,
                    "request_uid": item.request_uid,
                    "component": item.component,
                }
                for item in self.violations
            ],
            "completed": self.completed,
            "failed": self.failed,
            "canceled": self.canceled,
            "pending": self.pending,
        }


def verify_guard(guard: FleetGuard) -> InvariantReport:
    report = InvariantReport()

    for record in guard.requests.values():
        report.checks_run += 1
        envelope = record.envelope
        if record.state == RequestState.COMPLETED:
            report.completed += 1
            response = record.response
            if response is None:
                report.violations.append(
                    Rejection(
                        "completed_without_response",
                        f"{record.request_uid} is completed but has no response",
                        record.terminal_at or 0.0,
                        record.request_uid,
                        "invariant",
                    )
                )
                continue
            expected = envelope.headers.core_tuple()
            actual = response.headers.core_tuple()
            identity_matches = (
                response.request_uid == envelope.request_uid
                and response.client_conn_id == envelope.client_conn_id
                and response.tenant_id == envelope.tenant_id
                and response.migration_generation == envelope.migration_generation
                and actual == expected
                and response.backend_connection_id == record.backend_connection_id
            )
            if not identity_matches:
                report.violations.append(
                    Rejection(
                        "response_identity_mismatch",
                        f"response {response.request_uid} crossed connection/tenant/"
                        f"generation/header boundary",
                        response.received_at,
                        record.request_uid,
                        "invariant",
                    )
                )
        elif record.state == RequestState.FAILED:
            report.failed += 1
        elif record.state == RequestState.CANCELED:
            report.canceled += 1
        else:
            report.pending += 1
            report.violations.append(
                Rejection(
                    "request_still_pending",
                    f"{record.request_uid} remains in state {record.state}",
                    record.updated_at,
                    record.request_uid,
                    "invariant",
                )
            )

    memory = guard.memory_snapshot()
    for name, snapshot in memory["registries"].items():
        report.checks_run += 1
        if (
            snapshot["entries"] > snapshot["max_entries"]
            or snapshot["bytes"] > snapshot["max_bytes"]
            or snapshot["peak_entries"] > snapshot["max_entries"]
            or snapshot["peak_bytes"] > snapshot["max_bytes"]
        ):
            report.violations.append(
                Rejection(
                    "memory_cap_violation",
                    f"{name} exceeded a hard cap: {snapshot}",
                    0.0,
                    None,
                    "memory",
                )
            )

    for context_key, context_snapshot in memory["qpack_tables"].items():
        table = context_snapshot["table"]
        report.checks_run += 1
        if (
            table["used_bytes"] > table["capacity_bytes"]
            or table["entries"] > table["max_entries"]
            or table["peak_used_bytes"] > table["max_capacity_bytes"]
        ):
            report.violations.append(
                Rejection(
                    "qpack_table_cap_violation",
                    f"{context_key} exceeded table cap: {table}",
                    0.0,
                    None,
                    "memory",
                )
            )

    return report
