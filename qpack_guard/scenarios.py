"""Deterministic incident replay, randomized chaos suite and memory probes."""

from __future__ import annotations

import random
import traceback
from dataclasses import dataclass, field
from typing import Any

from .checks import InvariantReport, verify_guard
from .guard import FleetGuard, GuardRejected, SectionDecision
from .legacy import LegacyIncident, run_legacy_incident
from .model import (
    BackendResponse,
    ErrorCode,
    GuardLimits,
    HeaderSet,
    PendingSection,
    Rejection,
    RequestRecord,
)
from .performance import run_performance_benchmark
from .qpack import QpackError, encode_section
from .bounded import BoundedRegistry, LimitExceeded


FAULT_START_S = 0.10
FAULT_DEADLINE_S = FAULT_START_S + 1.8


def tenant_a_headers(kind: str, sequence: int) -> HeaderSet:
    return HeaderSet(
        authority="a.example.test",
        tenant_id="tenant-a",
        cookie=f"cookie-a-{kind}-{sequence:04d}",
        trace_id=f"00-a-{kind}-{sequence:012d}-0001",
    )


def tenant_b_headers(kind: str, sequence: int) -> HeaderSet:
    return HeaderSet(
        authority="b.example.test",
        tenant_id="tenant-b",
        cookie=f"cookie-b-{kind}-{sequence:04d}",
        trace_id=f"00-b-{kind}-{sequence:012d}-0002",
    )


def _encoded_for(
    guard: FleetGuard,
    record: RequestRecord,
    headers: HeaderSet,
    *,
    use_dynamic_table: bool = True,
):
    context = guard.context(
        record.envelope.ingress_edge_id, record.envelope.client_conn_id
    )
    return encode_section(
        headers,
        context.table,
        section_uid=f"section-{record.request_uid}",
        context_key=context.context_key,
        context_epoch=context.epoch,
        capacity_generation=context.capacity_generation,
        use_dynamic_table=use_dynamic_table,
    )


def _respond(
    guard: FleetGuard,
    record: RequestRecord,
    headers: HeaderSet,
    now: float,
    *,
    status: int = 200,
    backend_id: str | None = None,
) -> RequestRecord:
    if record.state == "headers_complete":
        guard.forward_request(record, backend_id=backend_id, now=now)
    response = BackendResponse(
        request_uid=record.request_uid,
        client_conn_id=record.envelope.client_conn_id,
        tenant_id=record.envelope.tenant_id,
        migration_generation=record.envelope.migration_generation,
        backend_connection_id=record.backend_connection_id or "",
        status=status,
        headers=headers,
        received_at=now,
    )
    completed = guard.complete_response(response, now)
    assert completed is record
    return record


def run_full_request(
    guard: FleetGuard,
    *,
    client_conn_id: str,
    stream_id: int,
    headers: HeaderSet,
    now: float,
    edge_id: str | None = None,
    deadline_at: float | None = None,
    use_dynamic_table: bool = True,
) -> RequestRecord:
    record = guard.create_request(
        client_conn_id=client_conn_id,
        stream_id=stream_id,
        headers=headers,
        now=now,
        edge_id=edge_id,
        deadline_at=deadline_at,
    )
    encoded = _encoded_for(
        guard, record, headers, use_dynamic_table=use_dynamic_table
    )
    decision = guard.accept_encoded_section(record, encoded, now)
    if not decision.accepted:
        raise AssertionError(
            f"full request {record.request_uid} rejected: {decision.rejection}"
        )
    _respond(guard, record, headers, now + 0.004)
    return record


@dataclass
class IncidentResult:
    seed: int
    guard: FleetGuard
    invariant: InvariantReport
    legacy: LegacyIncident
    named: dict[str, RequestRecord] = field(default_factory=dict)
    decisions: dict[str, SectionDecision] = field(default_factory=dict)
    fault_start_s: float = FAULT_START_S
    final_sweep_s: float = FAULT_DEADLINE_S
    recovery_window_s: float = 0.0
    unaffected_b_completed: int = 0
    expected_outcomes: dict[str, str] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "fault_start_s": self.fault_start_s,
            "final_sweep_s": self.final_sweep_s,
            "recovery_window_s": self.recovery_window_s,
            "recovery_limit_s": GuardLimits().recovery_limit_s,
            "invariant": self.invariant.snapshot(),
            "counters": self.guard.counter_snapshot(),
            "memory": self.guard.memory_snapshot(),
            "unaffected_b_completed": self.unaffected_b_completed,
            "expected_outcomes": self.expected_outcomes,
            "legacy_symptoms": self.legacy.symptoms,
            "legacy_all_reproduced": self.legacy.all_symptoms_reproduced,
        }


def run_incident(seed: int = 81727) -> IncidentResult:
    guard = FleetGuard(GuardLimits())
    guard.register_client(
        "conn-a", "tenant-a", "a.example.test", "edge-1", 0.0,
        initial_qpack_capacity=4096,
    )
    guard.register_client(
        "conn-b", "tenant-b", "b.example.test", "edge-2", 0.0,
        initial_qpack_capacity=4096,
    )
    guard.register_backend("backend-tenant-a-edge-1", "tenant-a", "edge-1")
    guard.register_backend("backend-tenant-a-edge-2", "tenant-a", "edge-2")
    guard.register_backend("backend-tenant-b-edge-2", "tenant-b", "edge-2")

    named: dict[str, RequestRecord] = {}
    decisions: dict[str, SectionDecision] = {}
    expected: dict[str, str] = {}

    named["a-prefault"] = run_full_request(
        guard,
        client_conn_id="conn-a",
        stream_id=4,
        headers=tenant_a_headers("prefault", 1),
        now=0.02,
        edge_id="edge-1",
    )
    expected["a-prefault"] = "completed"

    for index, now in enumerate((0.03, 0.12, 0.20, 0.30)):
        named[f"b-{index}"] = run_full_request(
            guard,
            client_conn_id="conn-b",
            stream_id=4 + index * 4,
            headers=tenant_b_headers("steady", index + 1),
            now=now,
            edge_id="edge-2",
        )
        expected[f"b-{index}"] = "completed"

    named["a-complete"] = run_full_request(
        guard,
        client_conn_id="conn-a",
        stream_id=8,
        headers=tenant_a_headers("complete", 2),
        now=FAULT_START_S,
        edge_id="edge-1",
    )
    expected["a-complete"] = "completed"

    migration_headers = tenant_a_headers("migration", 3)
    named["a-migrate"] = guard.create_request(
        client_conn_id="conn-a",
        stream_id=20,
        headers=migration_headers,
        now=0.105,
        edge_id="edge-1",
        deadline_at=FAULT_DEADLINE_S,
    )
    encoded_migration = _encoded_for(guard, named["a-migrate"], migration_headers)
    decision = guard.accept_encoded_section(
        named["a-migrate"], encoded_migration, 0.106
    )
    assert decision.accepted, decision.rejection
    guard.forward_request(named["a-migrate"], now=0.107)
    expected["a-migrate"] = "completed_after_migration"

    capacity_headers = tenant_a_headers("capacity", 4)
    named["a-cap"] = guard.create_request(
        client_conn_id="conn-a",
        stream_id=32,
        headers=capacity_headers,
        now=0.11,
        edge_id="edge-1",
        deadline_at=FAULT_DEADLINE_S,
    )
    encoded_capacity = _encoded_for(guard, named["a-cap"], capacity_headers)

    named["a-orphan"] = guard.create_request(
        client_conn_id="conn-a",
        stream_id=40,
        headers=tenant_a_headers("orphan", 12),
        now=0.110,
        edge_id="edge-1",
        deadline_at=FAULT_DEADLINE_S,
    )
    expected["a-orphan"] = "failed_by_deadline"

    cancel_headers = tenant_a_headers("cancel", 5)
    named["a-cancel"] = guard.create_request(
        client_conn_id="conn-a",
        stream_id=12,
        headers=cancel_headers,
        now=0.115,
        edge_id="edge-1",
        deadline_at=FAULT_DEADLINE_S,
    )
    encoded_cancel = _encoded_for(guard, named["a-cancel"], cancel_headers)
    pending_cancel = guard.begin_section(
        named["a-cancel"], len(encoded_cancel.wire), 0.116
    )
    first_chunk = encoded_cancel.wire[: max(1, len(encoded_cancel.wire) // 3)]
    fragment_result = guard.feed_section_fragment(
        pending_cancel.section_uid, first_chunk, 0.116
    )
    assert isinstance(fragment_result, PendingSection)
    cancel_section_uid = pending_cancel.section_uid
    guard.cancel_request(request_uid=named["a-cancel"].request_uid, now=0.125)
    expected["a-cancel"] = "canceled"

    capacity_key = "edge-1:conn-a"
    applied = guard.update_qpack_capacity(capacity_key, 2048, 1, 0.120)
    assert not isinstance(applied, Rejection)
    stale_capacity = guard.update_qpack_capacity(capacity_key, 8192, 0, 0.130)
    assert isinstance(stale_capacity, Rejection)
    assert stale_capacity.code == ErrorCode.STALE_CAPACITY
    applied_shrink = guard.update_qpack_capacity(capacity_key, 128, 2, 0.140)
    assert not isinstance(applied_shrink, Rejection)

    decisions["a-cap"] = guard.accept_encoded_section(
        named["a-cap"], encoded_capacity, 0.145
    )
    assert not decisions["a-cap"].accepted
    assert named["a-cap"].state == "failed"
    expected["a-cap"] = "failed_explicit_qpack_reference"

    old_reuse_headers = tenant_a_headers("reuse-old", 6)
    named["a-old-reuse"] = guard.create_request(
        client_conn_id="conn-a",
        stream_id=16,
        headers=old_reuse_headers,
        now=0.12,
        edge_id="edge-1",
        deadline_at=FAULT_DEADLINE_S,
    )
    encoded_old_reuse = _encoded_for(
        guard, named["a-old-reuse"], old_reuse_headers
    )
    pending_old = guard.begin_section(
        named["a-old-reuse"], len(encoded_old_reuse.wire), 0.121
    )
    old_chunk = encoded_old_reuse.wire[: max(1, len(encoded_old_reuse.wire) // 2)]
    old_fragment = guard.feed_section_fragment(
        pending_old.section_uid, old_chunk, 0.121
    )
    assert isinstance(old_fragment, PendingSection)
    old_section_uid = pending_old.section_uid
    guard.cancel_request(
        request_uid=named["a-old-reuse"].request_uid, now=0.135
    )
    expected["a-old-reuse"] = "canceled_before_id_reuse"

    migration_result = guard.migrate_connection("conn-a", 1, "edge-2", "path-2", 0.15)
    assert not isinstance(migration_result, Rejection)

    restart_headers = tenant_a_headers("restart", 7)
    named["a-restart"] = guard.create_request(
        client_conn_id="conn-a",
        stream_id=28,
        headers=restart_headers,
        now=0.155,
        edge_id="edge-1",
        deadline_at=FAULT_DEADLINE_S,
    )
    encoded_restart = _encoded_for(guard, named["a-restart"], restart_headers)
    pending_restart = guard.begin_section(
        named["a-restart"], len(encoded_restart.wire), 0.156
    )
    guard.feed_section_fragment(
        pending_restart.section_uid,
        encoded_restart.wire[: max(1, len(encoded_restart.wire) // 2)],
        0.156,
    )
    new_epoch = guard.restart_qpack_context(capacity_key, 0.160)
    assert new_epoch == 1
    assert named["a-restart"].state == "failed"
    assert named["a-restart"].error_code == ErrorCode.QPACK_RESTART
    expected["a-restart"] = "failed_explicit_context_restart"
    restart_capacity = guard.update_qpack_capacity(capacity_key, 4096, 1, 0.165)
    assert not isinstance(restart_capacity, Rejection)

    newgen_headers = tenant_a_headers("new-generation", 9)
    named["a-newgen"] = run_full_request(
        guard,
        client_conn_id="conn-a",
        stream_id=24,
        headers=newgen_headers,
        now=0.170,
        edge_id="edge-2",
        deadline_at=FAULT_DEADLINE_S,
    )
    expected["a-newgen"] = "completed_on_migration_generation"

    reused_headers = tenant_a_headers("reuse-new", 8)
    named["a-reused-id"] = run_full_request(
        guard,
        client_conn_id="conn-a",
        stream_id=16,
        headers=reused_headers,
        now=0.180,
        edge_id="edge-2",
        deadline_at=FAULT_DEADLINE_S,
    )
    assert named["a-reused-id"].envelope.occupancy_epoch == 1
    assert named["a-reused-id"].response.headers.core_tuple() == reused_headers.core_tuple()
    expected["a-reused-id"] = "completed_new_occupancy"

    goaway = guard.issue_goaway("edge-1", 1, 40, 0.180)
    assert not isinstance(goaway, Rejection)

    named["a-after-restart"] = run_full_request(
        guard,
        client_conn_id="conn-a",
        stream_id=36,
        headers=tenant_a_headers("after-restart", 10),
        now=0.190,
        edge_id="edge-1",
        deadline_at=FAULT_DEADLINE_S,
    )
    expected["a-after-restart"] = "completed_after_qpack_restart"

    goaway_rejected_code: str | None = None
    try:
        guard.create_request(
            client_conn_id="conn-a",
            stream_id=44,
            headers=tenant_a_headers("goaway", 11),
            now=0.200,
            edge_id="edge-1",
            deadline_at=FAULT_DEADLINE_S,
        )
    except GuardRejected as error:
        goaway_rejected_code = error.rejection.code
    assert goaway_rejected_code == ErrorCode.GOAWAY_REJECTED
    expected["a-goaway-stream"] = "rejected_explicitly"

    stale_goaway = guard.issue_goaway("edge-1", 0, 800, 0.230)
    assert isinstance(stale_goaway, Rejection)
    assert stale_goaway.code == ErrorCode.STALE_GOAWAY

    stale_migration_ack = guard.confirm_migration("conn-a", 0, 0.220)
    assert stale_migration_ack is not None
    assert stale_migration_ack.code == ErrorCode.STALE_MIGRATION

    late_cancel_fragment = guard.feed_section_fragment(
        cancel_section_uid,
        encoded_cancel.wire[len(first_chunk):],
        0.220,
    )
    assert isinstance(late_cancel_fragment, SectionDecision)
    assert not late_cancel_fragment.accepted

    late_old_fragment = guard.feed_section_fragment(
        old_section_uid,
        encoded_old_reuse.wire[len(old_chunk):],
        0.240,
    )
    assert isinstance(late_old_fragment, SectionDecision)
    assert not late_old_fragment.accepted

    ack_cancel = guard.handle_delayed_ack(
        section_uid=cancel_section_uid,
        request_uid=named["a-cancel"].request_uid,
        client_conn_id="conn-a",
        stream_id=12,
        qpack_epoch=0,
        now=0.250,
    )
    assert ack_cancel is not None and ack_cancel.code == ErrorCode.LATE_FRAGMENT

    ack_old = guard.handle_delayed_ack(
        section_uid=old_section_uid,
        request_uid=named["a-old-reuse"].request_uid,
        client_conn_id="conn-a",
        stream_id=16,
        qpack_epoch=0,
        now=0.260,
    )
    assert ack_old is not None and ack_old.code == ErrorCode.LATE_FRAGMENT

    rogue_response = BackendResponse(
        request_uid=named["a-migrate"].request_uid,
        client_conn_id="conn-a",
        tenant_id="tenant-b",
        migration_generation=0,
        backend_connection_id="backend-tenant-a-edge-1",
        status=200,
        headers=tenant_b_headers("rogue", 99),
        received_at=0.210,
    )
    rogue_result = guard.complete_response(rogue_response, 0.210)
    assert rogue_result is named["a-migrate"]
    assert named["a-migrate"].state == "forwarded"

    correct_migration_response = BackendResponse(
        request_uid=named["a-migrate"].request_uid,
        client_conn_id="conn-a",
        tenant_id="tenant-a",
        migration_generation=0,
        backend_connection_id=named["a-migrate"].backend_connection_id or "",
        status=200,
        headers=migration_headers,
        received_at=0.300,
    )
    migration_result = guard.complete_response(correct_migration_response, 0.300)
    assert migration_result is named["a-migrate"]
    assert named["a-migrate"].state == "completed"
    expected["a-migrate"] = "completed_with_original_fields"

    guard.sweep_deadlines(0.400)
    timed_out = guard.sweep_deadlines(FAULT_DEADLINE_S)
    assert named["a-orphan"] in timed_out
    assert named["a-orphan"].error_code == ErrorCode.RECOVERY_DEADLINE

    invariant = verify_guard(guard)
    unaffected_b = [
        record
        for record in guard.requests.values()
        if record.envelope.tenant_id == "tenant-b"
    ]
    unaffected_b_completed = sum(
        1
        for record in unaffected_b
        if record.state == "completed"
        and record.response is not None
        and record.response.headers.core_tuple()
        == record.envelope.headers.core_tuple()
    )

    terminal_times = [
        record.terminal_at or 0.0
        for key, record in named.items()
        if key != "a-prefault" and record.terminal_at is not None
    ]
    recovery_window = max(terminal_times) - FAULT_START_S

    legacy = run_legacy_incident()
    return IncidentResult(
        seed=seed,
        guard=guard,
        invariant=invariant,
        legacy=legacy,
        named=named,
        decisions=decisions,
        recovery_window_s=recovery_window,
        unaffected_b_completed=unaffected_b_completed,
        expected_outcomes=expected,
    )


def _random_headers(rng: random.Random, tenant: str, sequence: int) -> HeaderSet:
    kind = rng.choice(("chaos", "migration", "cancel", "table", "goaway"))
    if tenant == "a":
        return tenant_a_headers(kind, sequence)
    return tenant_b_headers(kind, sequence)


def run_chaos_episode(rng: random.Random, episode_index: int) -> dict[str, Any]:
    guard = FleetGuard(GuardLimits())
    guard.register_client(
        "conn-a", "tenant-a", "a.example.test", "edge-1", 0.0,
        initial_qpack_capacity=rng.choice((256, 1024, 4096, 8192)),
    )
    guard.register_client(
        "conn-b", "tenant-b", "b.example.test", "edge-2", 0.0,
        initial_qpack_capacity=rng.choice((256, 1024, 4096, 8192)),
    )

    tenant_counters = {"a": 0, "b": 0}
    active_forwarded: list[RequestRecord] = []
    fault_start = rng.uniform(0.08, 0.16)
    request_count = rng.randint(12, 22)

    for index in range(request_count):
        tenant = rng.choice(("a", "b"))
        tenant_counters[tenant] += 1
        sequence = tenant_counters[tenant]
        conn_id = f"conn-{tenant}"
        edge_id = "edge-1" if tenant == "a" else "edge-2"
        stream_id = 4 + sequence * 4
        headers = _random_headers(rng, tenant, episode_index * 1000 + sequence)
        now = rng.uniform(0.01, 0.24)
        try:
            record = guard.create_request(
                client_conn_id=conn_id,
                stream_id=stream_id,
                headers=headers,
                now=now,
                edge_id=edge_id,
                deadline_at=FAULT_DEADLINE_S,
            )
        except GuardRejected:
            continue
        encoded = _encoded_for(guard, record, headers)
        decision = guard.accept_encoded_section(record, encoded, now)
        if not decision.accepted:
            continue
        if rng.random() < 0.62:
            _respond(guard, record, headers, now + rng.uniform(0.002, 0.02))
        else:
            guard.forward_request(record, now=now)
            active_forwarded.append(record)

    fault_time = fault_start + rng.uniform(0.02, 0.18)
    context_key = rng.choice(("edge-1:conn-a", "edge-2:conn-b"))
    capacity = rng.choice((128, 256, 512, 1024, 2048, 8192, 65536))
    capacity_result = guard.update_qpack_capacity(context_key, capacity, 1, fault_time)
    capacity_ok = not isinstance(capacity_result, Rejection)
    stale_capacity = guard.update_qpack_capacity(context_key, 65536, 0, fault_time + 0.005)
    stale_capacity_ok = isinstance(stale_capacity, Rejection)

    if rng.random() < 0.7:
        victim_headers = tenant_a_headers("restart-victim", episode_index)
        victim = guard.create_request(
            client_conn_id="conn-a",
            stream_id=900 + episode_index,
            headers=victim_headers,
            now=fault_time,
            edge_id="edge-1",
            deadline_at=FAULT_DEADLINE_S,
        )
        encoded_victim = _encoded_for(guard, victim, victim_headers)
        pending = guard.begin_section(victim, len(encoded_victim.wire), fault_time)
        guard.feed_section_fragment(
            pending.section_uid,
            encoded_victim.wire[: max(1, len(encoded_victim.wire) // 2)],
            fault_time,
        )
        guard.restart_qpack_context("edge-1:conn-a", fault_time + 0.01)

    if active_forwarded and rng.random() < 0.8:
        victim = rng.choice(active_forwarded)
        if not victim.is_terminal:
            guard.cancel_request(
                request_uid=victim.request_uid, now=fault_time + 0.02
            )
            if rng.random() < 0.6:
                reuse_headers = tenant_a_headers("reuse-chaos", episode_index)
                try:
                    reused = run_full_request(
                        guard,
                        client_conn_id=victim.envelope.client_conn_id,
                        stream_id=victim.envelope.stream_id,
                        headers=reuse_headers,
                        now=fault_time + 0.05,
                        edge_id=victim.envelope.ingress_edge_id,
                        deadline_at=FAULT_DEADLINE_S,
                    )
                    assert reused.envelope.occupancy_epoch >= 1
                except GuardRejected:
                    pass

    if rng.random() < 0.5:
        migration = guard.migrate_connection(
            "conn-a", 1, "edge-2", f"path-chaos-{episode_index}", fault_time + 0.03
        )
        migration_ok = not isinstance(migration, Rejection)
        guard.confirm_migration("conn-a", 0, fault_time + 0.08)
    else:
        migration_ok = True

    if rng.random() < 0.5:
        goaway = guard.issue_goaway("edge-1", 1, 10_000, fault_time + 0.04)
        goaway_ok = not isinstance(goaway, Rejection)
    else:
        goaway_ok = True

    for record in list(guard.requests.values()):
        if record.is_terminal:
            continue
        if record.state == "headers_complete":
            guard.forward_request(record, now=fault_time + 0.1)
        if record.state == "forwarded":
            response = BackendResponse(
                request_uid=record.request_uid,
                client_conn_id=record.envelope.client_conn_id,
                tenant_id=record.envelope.tenant_id,
                migration_generation=record.envelope.migration_generation,
                backend_connection_id=record.backend_connection_id or "",
                status=200,
                headers=record.envelope.headers,
                received_at=fault_time + 0.12,
            )
            guard.complete_response(response, fault_time + 0.12)

    timed_out = guard.sweep_deadlines(FAULT_DEADLINE_S)
    invariant = verify_guard(guard)
    terminal_times = [
        record.terminal_at or 0.0
        for record in guard.requests.values()
        if record.terminal_at is not None
    ]
    recovery_max = max(terminal_times, default=0.0) - fault_start
    result = {
        "episode": episode_index,
        "ok": invariant.ok and capacity_ok and stale_capacity_ok and migration_ok and goaway_ok,
        "invariant_violations": len(invariant.violations),
        "violations": invariant.snapshot()["violations"],
        "requests": len(guard.requests),
        "completed": invariant.completed,
        "failed": invariant.failed,
        "canceled": invariant.canceled,
        "pending": invariant.pending,
        "timed_out": len(timed_out),
        "recovery_max_s": max(0.0, recovery_max),
        "counters": guard.counter_snapshot(),
        "memory": guard.memory_snapshot(),
    }
    return result


def run_chaos_suite(seed: int = 81727, episodes: int = 80) -> dict[str, Any]:
    rng = random.Random(seed)
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    started = time_perf()
    for index in range(episodes):
        try:
            result = run_chaos_episode(rng, index)
            results.append(result)
            if not result["ok"]:
                failures.append(result)
        except Exception as error:  # noqa: BLE001 - suite reports every episode
            failures.append(
                {
                    "episode": index,
                    "ok": False,
                    "exception": f"{type(error).__name__}: {error}",
                    "traceback": traceback.format_exc(limit=4),
                }
            )
    recovery_values = [item["recovery_max_s"] for item in results if "recovery_max_s" in item]
    return {
        "seed": seed,
        "episodes": episodes,
        "passed": episodes - len(failures),
        "failed": len(failures),
        "success_rate": (episodes - len(failures)) / episodes,
        "recovery_max_s": max(recovery_values, default=0.0),
        "recovery_p95_s": sorted(recovery_values)[int(0.95 * (len(recovery_values) - 1))]
        if recovery_values
        else 0.0,
        "failures": failures,
        "episodes_detail": results,
        "wall_seconds": time_perf() - started,
    }


def time_perf() -> float:
    import time

    return time.perf_counter()


def run_memory_probe() -> dict[str, Any]:
    limits = GuardLimits(
        qpack_table_bytes=256,
        qpack_table_entries=8,
        pending_sections=2,
        pending_section_bytes=8192,
        pending_acks=2,
        pending_ack_bytes=4096,
        cancellation_records=2,
        cancellation_bytes=4096,
        migration_records=2,
        migration_bytes=8192,
        request_records=2,
        request_bytes=8192,
        goaway_records=2,
    )
    guard = FleetGuard(limits)
    guard.register_client(
        "mem-conn", "tenant-a", "a.example.test", "edge-1", 0.0,
        initial_qpack_capacity=256,
    )
    context = guard.contexts["edge-1:mem-conn"]
    table_too_large = False
    try:
        context.table.insert("x" * 100, "y" * 200)
    except QpackError as error:
        table_too_large = error.code == ErrorCode.TABLE_TOO_LARGE

    over_capacity = guard.update_qpack_capacity("edge-1:mem-conn", 10_000, 1, 0.1)
    capacity_rejected = isinstance(over_capacity, Rejection)

    headers = tenant_a_headers("memory", 1)
    first = guard.create_request(
        client_conn_id="mem-conn", stream_id=4, headers=headers, now=0.1
    )
    second = guard.create_request(
        client_conn_id="mem-conn",
        stream_id=8,
        headers=tenant_a_headers("memory", 2),
        now=0.1,
    )
    request_cap_enforced = False
    try:
        guard.create_request(
            client_conn_id="mem-conn",
            stream_id=12,
            headers=tenant_a_headers("memory", 3),
            now=0.1,
        )
    except LimitExceeded:
        request_cap_enforced = True

    generic_registry = BoundedRegistry("probe", 2, 128)
    generic_registry.add("a", b"a" * 10)
    generic_registry.add("b", b"b" * 10)
    registry_cap_enforced = False
    try:
        generic_registry.add("c", b"c" * 10)
    except LimitExceeded:
        registry_cap_enforced = True

    return {
        "ok": table_too_large
        and capacity_rejected
        and request_cap_enforced
        and registry_cap_enforced,
        "table_entry_too_large_rejected": table_too_large,
        "oversized_settings_rejected": capacity_rejected,
        "request_registry_cap_enforced": request_cap_enforced,
        "generic_registry_cap_enforced": registry_cap_enforced,
        "memory_snapshot": guard.memory_snapshot(),
    }


def run_performance_scenarios(quick: bool = False) -> dict[str, Any]:
    report = run_performance_benchmark(
        rounds=2 if quick else 5,
        requests_per_round=120 if quick else 300,
        seed=81727,
    )
    limits = GuardLimits()
    return {
        "report": report.snapshot(),
        "within_budget": report.within_budget(
            limits.throughput_floor, limits.p99_increase_limit
        ),
        "violations": report.violations(
            limits.throughput_floor, limits.p99_increase_limit
        ),
        "gates": {
            "throughput_floor": limits.throughput_floor,
            "p99_increase_limit": limits.p99_increase_limit,
            "recovery_limit_s": limits.recovery_limit_s,
        },
    }
