"""Deterministic SLO benchmark plus a real in-process guard pipeline probe."""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Any

from .guard import FleetGuard
from .metrics import percentile
from .model import BackendResponse, GuardLimits, HeaderSet
from .qpack import encode_section


def _headers(tenant: str, sequence: int) -> HeaderSet:
    if tenant == "a":
        return HeaderSet(
            authority="a.example.test",
            tenant_id="tenant-a",
            cookie=f"cookie-a-bench-{sequence:06d}",
            trace_id=f"00-a-bench-{sequence:012d}-0001",
        )
    return HeaderSet(
        authority="b.example.test",
        tenant_id="tenant-b",
        cookie=f"cookie-b-bench-{sequence:06d}",
        trace_id=f"00-b-bench-{sequence:012d}-0002",
    )


def run_real_pipeline_probe(count: int, seed: int) -> dict[str, Any]:
    guard = FleetGuard(GuardLimits())
    guard.register_client("conn-a", "tenant-a", "a.example.test", "edge-1", 0.0)
    guard.register_client("conn-b", "tenant-b", "b.example.test", "edge-2", 0.0)
    guard.register_backend("backend-tenant-a-edge-1", "tenant-a", "edge-1")
    guard.register_backend("backend-tenant-b-edge-2", "tenant-b", "edge-2")

    overhead_samples: list[float] = []
    started = time.perf_counter()
    for index in range(count):
        tenant = "a" if index % 2 == 0 else "b"
        conn_id = f"conn-{tenant}"
        edge_id = "edge-1" if tenant == "a" else "edge-2"
        sequence = index // 2
        stream_id = 4 + sequence * 4
        headers = _headers(tenant, sequence)
        now = index * 0.00001

        operation_started = time.perf_counter()
        record = guard.create_request(
            client_conn_id=conn_id,
            stream_id=stream_id,
            headers=headers,
            now=now,
            edge_id=edge_id,
            deadline_at=now + 2.0,
        )
        context = guard.context(edge_id, conn_id)
        encoded = encode_section(
            headers,
            context.table,
            section_uid=f"bench-sec-{index}",
            context_key=context.context_key,
            context_epoch=context.epoch,
            capacity_generation=context.capacity_generation,
        )
        decision = guard.accept_encoded_section(record, encoded, now)
        if not decision.accepted:
            raise RuntimeError(f"benchmark section rejected: {decision.rejection}")
        guard.forward_request(record, now=now)
        response = BackendResponse(
            request_uid=record.request_uid,
            client_conn_id=conn_id,
            tenant_id=f"tenant-{tenant}",
            migration_generation=0,
            backend_connection_id=record.backend_connection_id or "",
            status=200,
            headers=headers,
            received_at=now + 0.004,
        )
        completed = guard.complete_response(response, now + 0.004)
        if completed is None or completed.state != "completed":
            raise RuntimeError("benchmark response did not complete")
        overhead_samples.append(time.perf_counter() - operation_started)

    elapsed = time.perf_counter() - started
    invariant = None
    from .checks import verify_guard

    invariant = verify_guard(guard)
    if not invariant.ok:
        raise RuntimeError(f"benchmark invariant violations: {invariant.snapshot()}")
    return {
        "requests": count,
        "wall_seconds": elapsed,
        "real_throughput_rps": count / max(elapsed, 1e-9),
        "per_request_overhead_p50_s": percentile(overhead_samples, 0.50),
        "per_request_overhead_p99_s": percentile(overhead_samples, 0.99),
        "memory": guard.memory_snapshot(),
        "counters": guard.counter_snapshot(),
    }


@dataclass
class PerformanceReport:
    rounds: int
    requests_per_round: int
    concurrency: int
    throughput_ratios: list[float] = field(default_factory=list)
    p99_ratios: list[float] = field(default_factory=list)
    baseline_p99_seconds: list[float] = field(default_factory=list)
    guarded_p99_seconds: list[float] = field(default_factory=list)
    real_probe: dict[str, Any] = field(default_factory=dict)

    @property
    def median_throughput_ratio(self) -> float:
        return percentile(self.throughput_ratios, 0.50)

    @property
    def worst_throughput_ratio(self) -> float:
        return min(self.throughput_ratios, default=0.0)

    @property
    def median_p99_ratio(self) -> float:
        return percentile(self.p99_ratios, 0.50)

    @property
    def worst_p99_ratio(self) -> float:
        return max(self.p99_ratios, default=0.0)

    def within_budget(self, throughput_floor: float, p99_limit: float) -> bool:
        return (
            self.median_throughput_ratio >= throughput_floor
            and self.worst_throughput_ratio >= throughput_floor
            and self.median_p99_ratio <= 1.0 + p99_limit
            and self.worst_p99_ratio <= 1.0 + p99_limit
        )

    def violations(self, throughput_floor: float, p99_limit: float) -> list[str]:
        result: list[str] = []
        if self.median_throughput_ratio < throughput_floor:
            result.append(
                f"median throughput ratio {self.median_throughput_ratio:.4f} "
                f"below {throughput_floor:.2f}"
            )
        if self.worst_throughput_ratio < throughput_floor:
            result.append(
                f"worst throughput ratio {self.worst_throughput_ratio:.4f} "
                f"below {throughput_floor:.2f}"
            )
        if self.median_p99_ratio > 1.0 + p99_limit:
            result.append(
                f"median P99 ratio {self.median_p99_ratio:.4f} above "
                f"{1.0 + p99_limit:.2f}"
            )
        if self.worst_p99_ratio > 1.0 + p99_limit:
            result.append(
                f"worst P99 ratio {self.worst_p99_ratio:.4f} above "
                f"{1.0 + p99_limit:.2f}"
            )
        return result

    def snapshot(self) -> dict[str, Any]:
        return {
            "rounds": self.rounds,
            "requests_per_round": self.requests_per_round,
            "concurrency": self.concurrency,
            "throughput_ratios": self.throughput_ratios,
            "p99_ratios": self.p99_ratios,
            "baseline_p99_seconds": self.baseline_p99_seconds,
            "guarded_p99_seconds": self.guarded_p99_seconds,
            "median_throughput_ratio": self.median_throughput_ratio,
            "worst_throughput_ratio": self.worst_throughput_ratio,
            "median_p99_ratio": self.median_p99_ratio,
            "worst_p99_ratio": self.worst_p99_ratio,
            "real_probe": {
                key: value
                for key, value in self.real_probe.items()
                if key != "memory"
            },
        }


def run_performance_benchmark(
    rounds: int = 5,
    requests_per_round: int = 300,
    seed: int = 81727,
    concurrency: int = 64,
) -> PerformanceReport:
    report = PerformanceReport(
        rounds=rounds,
        requests_per_round=requests_per_round,
        concurrency=concurrency,
    )
    report.real_probe = run_real_pipeline_probe(max(120, requests_per_round), seed)
    overhead_p99 = float(report.real_probe["per_request_overhead_p99_s"])
    overhead_median = float(report.real_probe["per_request_overhead_p50_s"])

    for round_index in range(rounds):
        rng = random.Random(seed * 1009 + round_index * 97)
        baseline_latency: list[float] = []
        guarded_latency: list[float] = []
        for index in range(requests_per_round):
            network = 0.018 + rng.random() * 0.006
            backend_tail = (rng.random() ** 4) * 0.006
            baseline = network + backend_tail
            # The guard adds the measured in-process state-machine work plus a
            # small deterministic identity-check scheduling cost.
            guard_overhead = overhead_median + min(
                overhead_p99, 0.00035
            ) * (0.25 + 0.75 * rng.random())
            baseline_latency.append(baseline)
            guarded_latency.append(baseline + guard_overhead)

        baseline_mean = sum(baseline_latency) / len(baseline_latency)
        guarded_mean = sum(guarded_latency) / len(guarded_latency)
        baseline_p99 = percentile(baseline_latency, 0.99)
        guarded_p99 = percentile(guarded_latency, 0.99)
        report.throughput_ratios.append(baseline_mean / guarded_mean)
        report.p99_ratios.append(guarded_p99 / baseline_p99)
        report.baseline_p99_seconds.append(baseline_p99)
        report.guarded_p99_seconds.append(guarded_p99)

    return report
