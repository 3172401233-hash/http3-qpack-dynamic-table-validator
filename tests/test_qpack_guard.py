from __future__ import annotations

import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from qpack_guard.bounded import BoundedRegistry, LimitExceeded
from qpack_guard.checks import verify_guard
from qpack_guard.guard import FleetGuard, GuardRejected
from qpack_guard.model import (
    BackendResponse,
    ErrorCode,
    GuardLimits,
    HeaderSet,
    Rejection,
    RequestState,
)
from qpack_guard.qpack import (
    QpackDynamicTable,
    QpackError,
    decode_section,
    decode_varint,
    encode_section,
    encode_varint,
)
from qpack_guard.scenarios import (
    run_chaos_suite,
    run_incident,
    run_memory_probe,
    run_performance_scenarios,
    run_full_request,
    tenant_a_headers,
    tenant_b_headers,
)
from qpack_guard.legacy import run_legacy_incident


class QpackCodecTests(unittest.TestCase):
    def test_varint_prefix_boundaries_round_trip(self) -> None:
        for prefix_bits, values in (
            (6, (0, 1, 62, 63, 64, 65, 126, 127, 128, 16383, 16384)),
            (8, (0, 1, 254, 255, 256, 1000, 65535)),
        ):
            for value in values:
                wire = encode_varint(value, prefix_bits)
                decoded, position = decode_varint(wire, 0, prefix_bits)
                self.assertEqual(decoded, value, (prefix_bits, value, wire.hex()))
                self.assertEqual(position, len(wire))

    def test_dynamic_table_evicts_fifo_and_accounts_size(self) -> None:
        table = QpackDynamicTable(capacity_bytes=220, max_entries=100)
        first = table.insert("cookie", "first-value")
        second = table.insert("cookie", "second-value-longer")
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertLessEqual(table.used_bytes, table.capacity_bytes)
        table.set_capacity(80)
        self.assertGreaterEqual(table.eviction_count, 1)
        with self.assertRaises(QpackError) as context:
            table.get_absolute(first.absolute_index)
        self.assertEqual(context.exception.code, ErrorCode.MISSING_TABLE_ENTRY)
        self.assertEqual(table.get_absolute(second.absolute_index).value, "second-value-longer")

    def test_entry_larger_than_capacity_is_rejected(self) -> None:
        table = QpackDynamicTable(capacity_bytes=64, max_entries=10)
        with self.assertRaises(QpackError) as context:
            table.insert("x" * 20, "y" * 100)
        self.assertEqual(context.exception.code, ErrorCode.TABLE_TOO_LARGE)

    def test_section_round_trip_uses_dynamic_references(self) -> None:
        table = QpackDynamicTable(4096, 128)
        headers = tenant_a_headers("unit", 1)
        encoded = encode_section(
            headers,
            table,
            section_uid="sec-1",
            context_key="edge-1:conn-a",
            context_epoch=0,
            capacity_generation=0,
        )
        decoded = decode_section(encoded.wire, table)
        self.assertEqual(decoded.core_tuple(), headers.core_tuple())
        self.assertTrue(any(op.kind == "dynamic" for op in encoded.operations))

    def test_stale_section_after_restart_cannot_decode(self) -> None:
        table = QpackDynamicTable(4096, 128)
        headers = tenant_a_headers("restart", 2)
        encoded = encode_section(
            headers,
            table,
            section_uid="sec-old",
            context_key="edge-1:conn-a",
            context_epoch=0,
            capacity_generation=0,
        )
        table.capacity_bytes = 4096
        fresh = QpackDynamicTable(4096, 128)
        with self.assertRaises(QpackError):
            decode_section(encoded.wire, fresh)


class BoundedRegistryTests(unittest.TestCase):
    def test_entry_and_byte_caps_are_hard(self) -> None:
        registry = BoundedRegistry("test", max_entries=2, max_bytes=200)
        registry.add("a", b"a" * 10)
        registry.add("b", b"b" * 10)
        with self.assertRaises(LimitExceeded):
            registry.add("c", b"c" * 10)
        registry.discard("a")
        registry.add("c", b"c" * 10)
        self.assertEqual(len(registry), 2)

        byte_registry = BoundedRegistry("bytes", max_entries=10, max_bytes=20)
        byte_registry.add("a", b"a" * 10, size=10)
        with self.assertRaises(LimitExceeded):
            byte_registry.add("b", b"b" * 15, size=15)
        self.assertEqual(byte_registry.rejected_puts, 1)


class GuardIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = FleetGuard(GuardLimits())
        self.guard.register_client(
            "conn-a", "tenant-a", "a.example.test", "edge-1", 0.0
        )
        self.guard.register_client(
            "conn-b", "tenant-b", "b.example.test", "edge-2", 0.0
        )

    def test_two_tenants_keep_authority_cookie_and_trace_boundaries(self) -> None:
        first_a = run_full_request(
            self.guard,
            client_conn_id="conn-a",
            stream_id=4,
            headers=tenant_a_headers("isolation", 1),
            now=0.01,
            edge_id="edge-1",
        )
        first_b = run_full_request(
            self.guard,
            client_conn_id="conn-b",
            stream_id=4,
            headers=tenant_b_headers("isolation", 1),
            now=0.02,
            edge_id="edge-2",
        )
        self.assertEqual(first_a.state, RequestState.COMPLETED)
        self.assertEqual(first_b.state, RequestState.COMPLETED)
        self.assertEqual(
            first_a.response.headers.core_tuple(),
            tenant_a_headers("isolation", 1).core_tuple(),
        )
        self.assertEqual(
            first_b.response.headers.core_tuple(),
            tenant_b_headers("isolation", 1).core_tuple(),
        )
        report = verify_guard(self.guard)
        self.assertTrue(report.ok, report.snapshot())

    def test_wrong_ingress_authority_is_rejected(self) -> None:
        bad = HeaderSet(
            authority="b.example.test",
            tenant_id="tenant-a",
            cookie="cross",
            trace_id="trace-cross",
        )
        with self.assertRaises(GuardRejected) as context:
            self.guard.create_request(
                client_conn_id="conn-a", stream_id=8, headers=bad, now=0.1
            )
        self.assertEqual(
            context.exception.rejection.code, ErrorCode.CROSS_TENANT_IDENTITY
        )

    def test_stream_id_reuse_requires_new_occupancy_epoch(self) -> None:
        old_headers = tenant_a_headers("reuse-old", 1)
        old = self.guard.create_request(
            client_conn_id="conn-a", stream_id=16, headers=old_headers, now=0.1
        )
        context = self.guard.context("edge-1", "conn-a")
        encoded = encode_section(
            old_headers,
            context.table,
            section_uid="old-section",
            context_key=context.context_key,
            context_epoch=context.epoch,
            capacity_generation=context.capacity_generation,
        )
        pending = self.guard.begin_section(old, len(encoded.wire), 0.11)
        self.guard.feed_section_fragment(
            pending.section_uid, encoded.wire[:20], 0.11
        )
        canceled = self.guard.cancel_request(
            request_uid=old.request_uid, now=0.12
        )
        self.assertIsNotNone(canceled)
        self.assertEqual(canceled.state, RequestState.CANCELED)

        late_fragment = self.guard.feed_section_fragment(
            pending.section_uid, encoded.wire[20:], 0.20
        )
        self.assertFalse(late_fragment.accepted)

        new_headers = tenant_a_headers("reuse-new", 2)
        reused = run_full_request(
            self.guard,
            client_conn_id="conn-a",
            stream_id=16,
            headers=new_headers,
            now=0.30,
            edge_id="edge-1",
        )
        self.assertEqual(reused.envelope.occupancy_epoch, 1)
        self.assertEqual(reused.state, RequestState.COMPLETED)
        self.assertEqual(reused.response.headers.cookie, new_headers.cookie)

        stale_ack = self.guard.handle_delayed_ack(
            section_uid=pending.section_uid,
            request_uid=old.request_uid,
            client_conn_id="conn-a",
            stream_id=16,
            qpack_epoch=0,
            now=0.40,
        )
        self.assertIsNotNone(stale_ack)
        self.assertEqual(stale_ack.code, ErrorCode.LATE_FRAGMENT)
        self.assertEqual(old.state, RequestState.CANCELED)

    def test_active_stream_id_cannot_be_reused(self) -> None:
        headers = tenant_a_headers("active", 1)
        first = self.guard.create_request(
            client_conn_id="conn-a", stream_id=20, headers=headers, now=0.1
        )
        self.assertEqual(first.state, RequestState.NEW)
        with self.assertRaises(GuardRejected) as context:
            self.guard.create_request(
                client_conn_id="conn-a",
                stream_id=20,
                headers=tenant_a_headers("active", 2),
                now=0.2,
            )
        self.assertEqual(
            context.exception.rejection.code, ErrorCode.STREAM_ID_IN_USE
        )

    def test_migration_generation_is_monotonic_and_fences_old_confirmation(self) -> None:
        migrated = self.guard.migrate_connection(
            "conn-a", 1, "edge-2", "path-2", 0.2
        )
        self.assertNotIsInstance(migrated, Rejection)
        stale = self.guard.migrate_connection(
            "conn-a", 0, "edge-1", "path-1", 0.3
        )
        self.assertIsInstance(stale, Rejection)
        self.assertEqual(stale.code, ErrorCode.STALE_MIGRATION)
        confirmation = self.guard.confirm_migration("conn-a", 0, 0.4)
        self.assertIsNotNone(confirmation)
        self.assertEqual(confirmation.code, ErrorCode.STALE_MIGRATION)

        request = run_full_request(
            self.guard,
            client_conn_id="conn-a",
            stream_id=24,
            headers=tenant_a_headers("gen1", 3),
            now=0.5,
        )
        self.assertEqual(request.envelope.migration_generation, 1)
        self.assertEqual(request.envelope.ingress_edge_id, "edge-2")

    def test_stale_capacity_and_oversized_capacity_are_rejected(self) -> None:
        self.guard.register_client(
            "capacity-conn", "tenant-a", "a.example.test", "edge-1", 0.0,
            initial_qpack_capacity=512,
        )
        key = "edge-1:capacity-conn"
        applied = self.guard.update_qpack_capacity(key, 1024, 1, 0.1)
        self.assertNotIsInstance(applied, Rejection)
        stale = self.guard.update_qpack_capacity(key, 512, 0, 0.2)
        self.assertIsInstance(stale, Rejection)
        self.assertEqual(stale.code, ErrorCode.STALE_CAPACITY)
        too_large = self.guard.update_qpack_capacity(key, 100_000, 2, 0.3)
        self.assertIsInstance(too_large, Rejection)
        self.assertEqual(too_large.code, ErrorCode.RESOURCE_LIMIT)

    def test_qpack_restart_fails_waiting_section_explicitly(self) -> None:
        headers = tenant_a_headers("restart", 9)
        record = self.guard.create_request(
            client_conn_id="conn-a", stream_id=28, headers=headers, now=0.1
        )
        context = self.guard.context("edge-1", "conn-a")
        encoded = encode_section(
            headers,
            context.table,
            section_uid="restart-section",
            context_key=context.context_key,
            context_epoch=context.epoch,
            capacity_generation=context.capacity_generation,
        )
        pending = self.guard.begin_section(record, len(encoded.wire), 0.11)
        self.guard.feed_section_fragment(
            pending.section_uid, encoded.wire[:30], 0.11
        )
        epoch = self.guard.restart_qpack_context("edge-1:conn-a", 0.12)
        self.assertEqual(epoch, 1)
        self.assertEqual(record.state, RequestState.FAILED)
        self.assertEqual(record.error_code, ErrorCode.QPACK_RESTART)
        self.assertEqual(len(self.guard.sections), 0)

    def test_goaway_fences_new_high_streams_and_old_epochs(self) -> None:
        goaway = self.guard.issue_goaway("edge-1", 1, 10, 0.1)
        self.assertNotIsInstance(goaway, Rejection)
        low = run_full_request(
            self.guard,
            client_conn_id="conn-a",
            stream_id=4,
            headers=tenant_a_headers("goaway-low", 1),
            now=0.2,
            edge_id="edge-1",
        )
        self.assertEqual(low.state, RequestState.COMPLETED)
        with self.assertRaises(GuardRejected) as context:
            self.guard.create_request(
                client_conn_id="conn-a",
                stream_id=12,
                headers=tenant_a_headers("goaway-high", 2),
                now=0.3,
                edge_id="edge-1",
            )
        self.assertEqual(
            context.exception.rejection.code, ErrorCode.GOAWAY_REJECTED
        )
        stale = self.guard.issue_goaway("edge-1", 0, 100, 0.4)
        self.assertIsInstance(stale, Rejection)
        self.assertEqual(stale.code, ErrorCode.STALE_GOAWAY)

    def test_deadline_sweep_fails_long_waiting_request(self) -> None:
        record = self.guard.create_request(
            client_conn_id="conn-a",
            stream_id=48,
            headers=tenant_a_headers("deadline", 1),
            now=0.0,
            deadline_at=1.0,
        )
        self.assertEqual(self.guard.sweep_deadlines(0.9), [])
        timed_out = self.guard.sweep_deadlines(1.0)
        self.assertIn(record, timed_out)
        self.assertEqual(record.state, RequestState.FAILED)
        self.assertEqual(record.error_code, ErrorCode.RECOVERY_DEADLINE)

    def test_late_response_for_canceled_request_is_discarded(self) -> None:
        headers = tenant_a_headers("late", 1)
        record = self.guard.create_request(
            client_conn_id="conn-a", stream_id=52, headers=headers, now=0.1
        )
        self.guard.cancel_request(request_uid=record.request_uid, now=0.2)
        response = BackendResponse(
            request_uid=record.request_uid,
            client_conn_id="conn-a",
            tenant_id="tenant-a",
            migration_generation=0,
            backend_connection_id="backend-tenant-a-edge-1",
            status=200,
            headers=headers,
            received_at=0.3,
        )
        result = self.guard.complete_response(response, 0.3)
        self.assertIs(result, record)
        self.assertEqual(record.state, RequestState.CANCELED)

    def test_mismatched_backend_response_does_not_complete_request(self) -> None:
        headers = tenant_a_headers("backend-bind", 1)
        record = self.guard.create_request(
            client_conn_id="conn-a", stream_id=56, headers=headers, now=0.1
        )
        context = self.guard.context("edge-1", "conn-a")
        encoded = encode_section(
            headers,
            context.table,
            section_uid="backend-bind-section",
            context_key=context.context_key,
            context_epoch=context.epoch,
            capacity_generation=context.capacity_generation,
        )
        decision = self.guard.accept_encoded_section(record, encoded, 0.105)
        self.assertTrue(decision.accepted, decision.rejection)
        self.guard.forward_request(record, now=0.11)
        rogue = BackendResponse(
            request_uid=record.request_uid,
            client_conn_id="conn-a",
            tenant_id="tenant-b",
            migration_generation=0,
            backend_connection_id=record.backend_connection_id or "",
            status=200,
            headers=tenant_b_headers("rogue", 1),
            received_at=0.12,
        )
        result = self.guard.complete_response(rogue, 0.12)
        self.assertIs(result, record)
        self.assertEqual(record.state, RequestState.FORWARDED)
        correct = BackendResponse(
            request_uid=record.request_uid,
            client_conn_id="conn-a",
            tenant_id="tenant-a",
            migration_generation=0,
            backend_connection_id=record.backend_connection_id or "",
            status=200,
            headers=headers,
            received_at=0.13,
        )
        completed = self.guard.complete_response(correct, 0.13)
        self.assertIs(completed, record)
        self.assertEqual(record.state, RequestState.COMPLETED)


class EndToEndScenarioTests(unittest.TestCase):
    def test_compound_incident_meets_all_acceptance_properties(self) -> None:
        incident = run_incident(seed=81727)
        self.assertTrue(incident.invariant.ok, incident.invariant.snapshot())
        self.assertLessEqual(incident.recovery_window_s, 2.0)
        self.assertEqual(incident.unaffected_b_completed, 4)
        self.assertEqual(incident.named["a-cancel"].state, RequestState.CANCELED)
        self.assertEqual(
            incident.named["a-cap"].error_code, ErrorCode.MISSING_TABLE_ENTRY
        )
        self.assertEqual(
            incident.named["a-restart"].error_code, ErrorCode.QPACK_RESTART
        )
        self.assertEqual(
            incident.named["a-orphan"].error_code, ErrorCode.RECOVERY_DEADLINE
        )
        self.assertEqual(
            incident.named["a-reused-id"].envelope.occupancy_epoch, 1
        )
        self.assertTrue(incident.legacy.all_symptoms_reproduced)
        memory = incident.guard.memory_snapshot()
        for snapshot in memory["registries"].values():
            self.assertLessEqual(snapshot["entries"], snapshot["max_entries"])
            self.assertLessEqual(snapshot["bytes"], snapshot["max_bytes"])

    def test_legacy_control_reproduces_concrete_cross_tenant_failure(self) -> None:
        legacy = run_legacy_incident()
        self.assertGreaterEqual(legacy.symptoms["cross_tenant_responses"], 2)
        self.assertGreaterEqual(legacy.symptoms["incomplete_reused_section"], 1)
        self.assertGreaterEqual(legacy.symptoms["long_blocked_requests"], 1)
        self.assertIn(606, legacy.blocked_stream_ids)
        mixed_edges = {response.edge_id for response in legacy.responses
                       if response.stream_id == 505}
        self.assertEqual(mixed_edges, {"edge-1", "edge-2"})

    def test_randomized_chaos_suite_passes_small_sample(self) -> None:
        suite = run_chaos_suite(seed=20261212, episodes=12)
        self.assertEqual(suite["failed"], 0, suite["failures"])
        self.assertEqual(suite["success_rate"], 1.0)
        self.assertLessEqual(suite["recovery_max_s"], 2.0)

    def test_memory_probe_enforces_caps(self) -> None:
        probe = run_memory_probe()
        self.assertTrue(probe["ok"], probe)

    def test_quick_performance_budget(self) -> None:
        performance = run_performance_scenarios(quick=True)
        self.assertTrue(performance["within_budget"], performance["violations"])
        self.assertGreaterEqual(
            performance["report"]["worst_throughput_ratio"], 0.80
        )
        self.assertLessEqual(
            performance["report"]["worst_p99_ratio"], 1.10
        )

    def test_acceptance_cli_report_written(self) -> None:
        from qpack_guard.acceptance import run_acceptance

        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "report.json"
            report = run_acceptance(quick=True, report_path=report_path)
            self.assertTrue(report["passed"], [
                check for check in report["checks"] if not check["passed"]
            ])
            self.assertTrue(report_path.exists())


class ConcurrencyTests(unittest.TestCase):
    def test_threads_share_registry_but_keep_connection_tables_isolated(self) -> None:
        guard = FleetGuard(GuardLimits())
        for thread_id in range(8):
            guard.register_client(
                f"conn-thread-{thread_id}",
                "tenant-a",
                "a.example.test",
                "edge-1",
                0.0,
            )

        def worker(thread_id: int) -> list[str]:
            completed = []
            for index in range(25):
                headers = tenant_a_headers("concurrent", thread_id * 100 + index)
                record = run_full_request(
                    guard,
                    client_conn_id=f"conn-thread-{thread_id}",
                    stream_id=4 + index * 4,
                    headers=headers,
                    now=index * 0.001 + thread_id * 0.0001,
                    edge_id="edge-1",
                )
                self.assertEqual(record.state, RequestState.COMPLETED)
                completed.append(record.request_uid)
            return completed

        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(worker, thread_id) for thread_id in range(8)]
            results = [future.result(timeout=10) for future in futures]

        unique_uids = {uid for batch in results for uid in batch}
        self.assertEqual(len(unique_uids), 200)
        report = verify_guard(guard)
        self.assertTrue(report.ok, report.snapshot())
        self.assertEqual(guard.counters.get("responses_completed"), 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
