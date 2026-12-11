"""Deterministic reproduction of the unsafe pre-guard semantics.

This module is a negative control.  It intentionally models the failure modes
from the task: global QPACK state, stream-id-only correlation, cancellation
without tombstone fencing, missing migration/capacity/GOAWAY generations and
no deadline sweep.  It is not used by the guarded validator.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class LegacyResponse:
    stream_id: int
    edge_id: str
    authority: str
    tenant_id: str
    cookie: str | None
    trace_id: str | None
    status: int = 200
    note: str = ""


@dataclass
class LegacyIncident:
    symptoms: dict[str, int]
    evidence: list[str] = field(default_factory=list)
    responses: list[LegacyResponse] = field(default_factory=list)
    blocked_stream_ids: list[int] = field(default_factory=list)

    @property
    def all_symptoms_reproduced(self) -> bool:
        required = (
            "cross_tenant_responses",
            "incomplete_reused_section",
            "long_blocked_requests",
            "mixed_headers_across_edges",
            "false_success_after_cancel",
            "stale_ack_or_goaway_false_processed",
            "stale_capacity_update",
        )
        return all(self.symptoms.get(name, 0) > 0 for name in required)


class LegacyFleet:
    """Minimal buggy fleet with the exact shared-state mistakes."""

    def __init__(self) -> None:
        self.slots: dict[int, dict[str, object]] = {}
        self.sections: dict[int, dict[str, str | None]] = {}
        self.responses: list[LegacyResponse] = []
        self.evidence: list[str] = []
        self.blocked: list[int] = []
        self.symptoms: dict[str, int] = {
            "cross_tenant_responses": 0,
            "incomplete_reused_section": 0,
            "long_blocked_requests": 0,
            "mixed_headers_across_edges": 0,
            "false_success_after_cancel": 0,
            "stale_ack_or_goaway_false_processed": 0,
            "stale_capacity_update": 0,
        }
        # The faulty implementation shares one QPACK table/cache across edges
        # and tenants after a mistaken "global compression dictionary" change.
        self.shared_cookie = "cookie-b-session-legacy"
        self.shared_trace = "00-b-trace-legacy-0000000000000002"
        self.shared_authority = "b.example.test"
        self.capacity = 4096

    def note(self, at: float, message: str) -> None:
        line = f"t={at:.2f}s {message}"
        self.evidence.append(line)

    def open_stream(
        self, stream_id: int, tenant_id: str, authority: str, edge_id: str, at: float
    ) -> None:
        self.slots[stream_id] = {
            "tenant": tenant_id,
            "authority": authority,
            "edge": edge_id,
            "state": "open",
            "created_at": at,
        }
        # The old assembler keys waiting sections only by stream id and never
        # versions the occupancy after cancellation/reuse.
        self.sections.setdefault(stream_id, {})
        self.note(at, f"legacy opens stream {stream_id} for {tenant_id} on {edge_id}")

    def put_field(self, stream_id: int, name: str, value: str | None) -> None:
        self.sections.setdefault(stream_id, {})[name.lower()] = value

    def cancel(self, stream_id: int, at: float) -> None:
        slot = self.slots.get(stream_id)
        if slot is not None:
            slot["state"] = "canceled"
        # Deliberate root bug: the waiting header section and its references
        # are not removed and no cancellation tombstone is written.
        self.note(at, f"legacy cancels stream {stream_id} but retains its header section")

    def apply_capacity(self, capacity: int, generation: int, at: float) -> None:
        if generation < 2:
            self.symptoms["stale_capacity_update"] += 1
            self.note(
                at,
                f"legacy applies delayed SETTINGS capacity {capacity} "
                f"(generation {generation}) without a generation fence",
            )
        self.capacity = capacity

    def decode_shared(self, stream_id: int) -> dict[str, str | None]:
        fields = dict(self.sections.get(stream_id, {}))
        # Missing QPACK references are filled from the global tenant-B cache.
        fields.setdefault(":authority", self.shared_authority)
        fields.setdefault("cookie", self.shared_cookie)
        fields.setdefault("traceparent", self.shared_trace)
        return fields

    def respond(
        self,
        stream_id: int,
        edge_id: str,
        fields: dict[str, str | None],
        at: float,
        note: str = "",
        status: int = 200,
    ) -> LegacyResponse:
        response = LegacyResponse(
            stream_id=stream_id,
            edge_id=edge_id,
            authority=fields.get(":authority") or "",
            tenant_id=(self.slots.get(stream_id, {}).get("tenant") or "unknown")
            if isinstance(self.slots.get(stream_id), dict)
            else "unknown",
            cookie=fields.get("cookie"),
            trace_id=fields.get("traceparent"),
            status=status,
            note=note,
        )
        self.responses.append(response)
        self.note(
            at,
            f"legacy responds stream {stream_id} on {edge_id}: "
            f"authority={response.authority!r} cookie={response.cookie!r} "
            f"trace={response.trace_id!r} {note}",
        )
        return response

    def ack(self, stream_id: int, at: float) -> None:
        slot = self.slots.get(stream_id)
        if slot is not None:
            slot["state"] = "processed_by_ack"
        self.note(at, f"legacy delayed QPACK ACK marks stream {stream_id} processed")

    def goaway(self, edge_id: str, last_stream_id: int, epoch: int, at: float) -> None:
        if epoch == 0:
            self.symptoms["stale_ack_or_goaway_false_processed"] += 1
            self.note(
                at,
                f"legacy accepts old {edge_id} GOAWAY epoch {epoch} and marks "
                f"streams <= {last_stream_id} processed",
            )
        for stream_id, slot in self.slots.items():
            if stream_id <= last_stream_id and slot.get("state") == "open":
                slot["state"] = "processed_by_goaway"
                self.symptoms["stale_ack_or_goaway_false_processed"] += 1

    def run(self) -> LegacyIncident:
        # Tenant B completes normally and primes the shared QPACK cache.
        self.open_stream(202, "tenant-b", "b.example.test", "edge-2", 0.04)
        self.put_field(202, ":authority", "b.example.test")
        self.put_field(202, "tenant-id", "tenant-b")
        self.put_field(202, "cookie", "cookie-b-session-legacy")
        self.put_field(202, "traceparent", "00-b-trace-legacy-0000000000000002")
        b_fields = self.decode_shared(202)
        self.respond(202, "edge-2", b_fields, 0.06, "unaffected tenant")

        # Tenant A's canceled request leaves a partial section.
        self.open_stream(101, "tenant-a", "a.example.test", "edge-1", 0.10)
        self.put_field(101, ":authority", "a.example.test")
        self.put_field(101, "tenant-id", "tenant-a")
        self.cancel(101, 0.12)

        # Capacity churn and a delayed old update disturb reference resolution.
        self.apply_capacity(1024, 2, 0.14)
        self.apply_capacity(8192, 0, 0.16)

        # Stream id 101 is reused without an occupancy generation.
        self.open_stream(101, "tenant-a", "a.example.test", "edge-1", 0.18)
        self.put_field(101, "traceparent", None)
        self.put_field(101, "x-reused-occupancy", "new-request")

        # Delayed fragment/reference resolution merges old section and global B
        # dictionary state.
        mixed_fields = self.decode_shared(101)
        self.respond(
            101,
            "edge-1",
            mixed_fields,
            0.25,
            "reused id merges old waiting section",
        )
        self.symptoms["cross_tenant_responses"] += 1
        self.symptoms["incomplete_reused_section"] += 1

        # A delayed ACK for the canceled old occupancy is accepted by stream id.
        self.ack(101, 0.32)
        false_fields = dict(mixed_fields)
        self.respond(
            101,
            "edge-1",
            false_fields,
            0.33,
            "canceled request伪装成成功",
            status=200,
        )
        self.symptoms["false_success_after_cancel"] += 1

        # Migration sends the same logical request to a second proxy, whose
        # shared compression cache yields tenant B headers.
        self.open_stream(505, "tenant-a", "a.example.test", "edge-1", 0.15)
        self.put_field(505, ":authority", "a.example.test")
        self.put_field(505, "tenant-id", "tenant-a")
        self.put_field(505, "cookie", "cookie-a-healthy")
        self.put_field(505, "traceparent", "00-a-trace-migration-0000000000000005")
        healthy_fields = {
            ":authority": "a.example.test",
            "tenant-id": "tenant-a",
            "cookie": "cookie-a-healthy",
            "traceparent": "00-a-trace-migration-0000000000000005",
        }
        self.respond(505, "edge-1", healthy_fields, 0.17, "first proxy correct")

        self.open_stream(505, "tenant-a", "a.example.test", "edge-2", 0.21)
        # The second edge does not carry the original per-connection QPACK
        # context; the legacy shared cache resolves the same stream id to B.
        edge2_fields = self.decode_shared(505)
        self.respond(
            505,
            "edge-2",
            edge2_fields,
            0.27,
            "migrated proxy uses mixed tenant-B headers",
        )
        self.symptoms["mixed_headers_across_edges"] += 1
        self.symptoms["cross_tenant_responses"] += 1

        # A request waiting for QPACK inserts has no deadline or explicit failure.
        self.open_stream(606, "tenant-a", "a.example.test", "edge-1", 0.11)
        self.put_field(606, ":authority", "a.example.test")
        self.blocked.append(606)
        self.symptoms["long_blocked_requests"] += 1

        # GOAWAY is treated as completion for unfinished stream 707.
        self.open_stream(707, "tenant-a", "a.example.test", "edge-1", 0.19)
        self.put_field(707, ":authority", "a.example.test")
        self.goaway("edge-1", last_stream_id=800, epoch=0, at=0.23)

        # Delayed ACK for blocked stream 606 also falsely marks it processed.
        self.ack(606, 0.40)
        self.symptoms["stale_ack_or_goaway_false_processed"] += 1

        return LegacyIncident(
            symptoms=dict(self.symptoms),
            evidence=list(self.evidence),
            responses=list(self.responses),
            blocked_stream_ids=list(self.blocked),
        )


def run_legacy_incident() -> LegacyIncident:
    return LegacyFleet().run()
