"""Generation-fenced edge guard and deterministic request state machine."""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass

from .bounded import BoundedRegistry, LimitExceeded
from .metrics import CounterSet, LatencyStats
from .model import (
    AckRecord,
    BackendConnection,
    BackendResponse,
    ClientConnection,
    ErrorCode,
    GoawayRecord,
    GuardLimits,
    HeaderSet,
    MigrationRecord,
    PendingSection,
    Rejection,
    RequestRecord,
    RequestState,
    RequestEnvelope,
)
from .qpack import EncodedSection, QpackContext, QpackError, decode_section


@dataclass
class StreamOccupancy:
    request_uid: str
    occupancy_epoch: int
    active: bool


@dataclass
class SectionDecision:
    accepted: bool
    record: RequestRecord
    headers: HeaderSet | None
    rejection: Rejection | None


class GuardRejected(RuntimeError):
    def __init__(self, rejection: Rejection) -> None:
        super().__init__(f"{rejection.code}: {rejection.detail}")
        self.rejection = rejection


class FleetGuard:
    """Thread-safe authoritative correlation layer for one validator fleet."""

    def __init__(self, limits: GuardLimits | None = None) -> None:
        self.limits = limits or GuardLimits()
        self._lock = threading.RLock()
        self._sequence = 0
        self.counters = CounterSet()
        self.latencies = LatencyStats()
        self.rejections: deque[Rejection] = deque(maxlen=8192)
        self.invariant_violations: list[Rejection] = []

        self.clients: dict[str, ClientConnection] = {}
        self.backends: dict[str, BackendConnection] = {}
        self.contexts: dict[str, QpackContext] = {}
        self.stream_index: dict[tuple[str, int], StreamOccupancy] = {}
        self.latest_goaway: dict[str, GoawayRecord] = {}

        self.requests = BoundedRegistry(
            "requests",
            self.limits.request_records,
            self.limits.request_bytes,
            size_fn=RequestRecord.memory_size,
        )
        self.sections = BoundedRegistry(
            "pending_header_sections",
            self.limits.pending_sections,
            self.limits.pending_section_bytes,
            size_fn=PendingSection.memory_size,
        )
        self.acks = BoundedRegistry(
            "ack_records",
            self.limits.pending_acks,
            self.limits.pending_ack_bytes,
            size_fn=lambda item: item.memory_size(),
        )
        self.cancellations = BoundedRegistry(
            "cancellation_tombstones",
            self.limits.cancellation_records,
            self.limits.cancellation_bytes,
            size_fn=lambda item: item.memory_size(),
        )
        self.migrations = BoundedRegistry(
            "migration_records",
            self.limits.migration_records,
            self.limits.migration_bytes,
            size_fn=MigrationRecord.memory_size,
        )
        self.goaways = BoundedRegistry(
            "goaway_records",
            self.limits.goaway_records,
            64 * 1024,
            size_fn=GoawayRecord.memory_size,
        )

    def _identifier(self, prefix: str) -> str:
        self._sequence += 1
        return f"{prefix}-{self._sequence:06d}"

    def _reject(
        self,
        code: str,
        detail: str,
        now: float,
        request_uid: str | None = None,
        component: str = "guard",
    ) -> Rejection:
        rejection = Rejection(code=code, detail=detail, at=now,
                               request_uid=request_uid, component=component)
        self.rejections.append(rejection)
        self.counters.increment(f"reject.{code}")
        self.counters.increment("rejections_total")
        return rejection

    def _context_key(self, edge_id: str, client_conn_id: str) -> str:
        return f"{edge_id}:{client_conn_id}"

    def context(self, edge_id: str, client_conn_id: str,
                initial_capacity: int | None = None) -> QpackContext:
        key = self._context_key(edge_id, client_conn_id)
        context = self.contexts.get(key)
        if context is None:
            context = QpackContext(
                key, edge_id, client_conn_id, self.limits, initial_capacity
            )
            self.contexts[key] = context
        return context

    def register_client(
        self,
        client_conn_id: str,
        tenant_id: str,
        authority: str,
        edge_id: str,
        now: float,
        *,
        initial_qpack_capacity: int | None = 4096,
    ) -> ClientConnection:
        with self._lock:
            if client_conn_id in self.clients:
                raise KeyError(f"client {client_conn_id} already registered")
            client = ClientConnection(
                client_conn_id=client_conn_id,
                tenant_id=tenant_id,
                authority=authority,
                active_edge_id=edge_id,
                registered_at=now,
            )
            self.clients[client_conn_id] = client
            migration = MigrationRecord(
                client_conn_id=client_conn_id,
                tenant_id=tenant_id,
                generation=0,
                edge_id=edge_id,
                path_id="path-0",
                occurred_at=now,
            )
            self.migrations.add(
                f"{client_conn_id}:0", migration, size=migration.memory_size()
            )
            self.context(edge_id, client_conn_id, initial_qpack_capacity)
            self.counters.increment("clients_registered")
            return client

    def register_backend(
        self, backend_id: str, tenant_id: str, edge_id: str, epoch: int = 0
    ) -> BackendConnection:
        with self._lock:
            backend = BackendConnection(backend_id, tenant_id, edge_id, epoch)
            self.backends[backend_id] = backend
            self.counters.increment("backends_registered")
            return backend

    def create_request(
        self,
        *,
        client_conn_id: str,
        stream_id: int,
        headers: HeaderSet,
        now: float,
        edge_id: str | None = None,
        deadline_at: float | None = None,
    ) -> RequestRecord:
        with self._lock:
            try:
                client = self.clients[client_conn_id]
            except KeyError as exc:
                rejection = self._reject(
                    ErrorCode.UNKNOWN_CLIENT,
                    f"unknown client connection {client_conn_id}",
                    now,
                )
                raise GuardRejected(rejection) from exc

            effective_edge = edge_id or client.active_edge_id
            if headers.tenant_id != client.tenant_id or headers.authority != client.authority:
                rejection = self._reject(
                    ErrorCode.CROSS_TENANT_IDENTITY,
                    "ingress header identity does not match authenticated connection",
                    now,
                )
                raise GuardRejected(rejection)

            goaway = self.latest_goaway.get(effective_edge)
            if goaway is not None and stream_id > goaway.last_stream_id:
                rejection = self._reject(
                    ErrorCode.GOAWAY_REJECTED,
                    f"stream {stream_id} is beyond GOAWAY last stream "
                    f"{goaway.last_stream_id}",
                    now,
                )
                raise GuardRejected(rejection)

            occupancy_key = (client_conn_id, stream_id)
            previous = self.stream_index.get(occupancy_key)
            if previous is not None and previous.active:
                existing = self.requests.get(previous.request_uid)
                if existing is not None and not existing.is_terminal:
                    rejection = self._reject(
                        ErrorCode.STREAM_ID_IN_USE,
                        f"stream {stream_id} already has active request "
                        f"{previous.request_uid}",
                        now,
                        previous.request_uid,
                    )
                    raise GuardRejected(rejection)
            occupancy_epoch = previous.occupancy_epoch + 1 if previous else 0

            context = self.context(effective_edge, client_conn_id)
            request_uid = self._identifier("req")
            envelope = RequestEnvelope(
                request_uid=request_uid,
                client_conn_id=client_conn_id,
                tenant_id=client.tenant_id,
                migration_generation=client.active_generation,
                stream_id=stream_id,
                ingress_edge_id=effective_edge,
                occupancy_epoch=occupancy_epoch,
                qpack_epoch=context.epoch,
                capacity_generation=context.capacity_generation,
                created_at=now,
                headers=headers,
            )
            record = RequestRecord(
                envelope=envelope,
                state=RequestState.NEW,
                created_at=now,
                updated_at=now,
                deadline_at=deadline_at if deadline_at is not None else now + self.limits.recovery_limit_s,
            )
            self.requests.add(request_uid, record, size=record.memory_size())
            self.stream_index[occupancy_key] = StreamOccupancy(
                request_uid=request_uid,
                occupancy_epoch=occupancy_epoch,
                active=True,
            )
            self.counters.increment("requests_created")
            return record

    def _require_record(self, request_uid: str, now: float) -> RequestRecord:
        record = self.requests.get(request_uid)
        if record is None:
            rejection = self._reject(
                ErrorCode.UNKNOWN_REQUEST,
                f"unknown request {request_uid}",
                now,
                request_uid,
            )
            raise GuardRejected(rejection)
        return record

    def begin_section(
        self, record: RequestRecord, expected_size: int, now: float
    ) -> PendingSection:
        with self._lock:
            section_uid = self._identifier("sec")
            record.section_uid = section_uid
            record.state = RequestState.HEADERS_PENDING
            record.updated_at = now
            pending = PendingSection(
                section_uid=section_uid,
                request_uid=record.request_uid,
                client_conn_id=record.envelope.client_conn_id,
                stream_id=record.envelope.stream_id,
                occupancy_epoch=record.envelope.occupancy_epoch,
                context_key=self._context_key(
                    record.envelope.ingress_edge_id,
                    record.envelope.client_conn_id,
                ),
                qpack_epoch=record.envelope.qpack_epoch,
                capacity_generation=record.envelope.capacity_generation,
                expected_size=expected_size,
                created_at=now,
            )
            self.sections.add(section_uid, pending, size=pending.memory_size())
            self.counters.increment("sections_opened")
            return pending

    def feed_section_fragment(
        self, section_uid: str, chunk: bytes, now: float
    ) -> SectionDecision | PendingSection:
        with self._lock:
            pending = self.sections.get(section_uid)
            if pending is None:
                rejection = self._reject(
                    ErrorCode.UNKNOWN_REQUEST,
                    f"unknown or removed header section {section_uid}",
                    now,
                )
                return SectionDecision(False, self._orphan_record(section_uid), None, rejection)
            record = self.requests.get(pending.request_uid)
            if record is None or record.is_terminal:
                self.sections.discard(section_uid)
                code = (
                    ErrorCode.LATE_FRAGMENT
                    if record is not None and record.state == RequestState.CANCELED
                    else ErrorCode.STALE_REQUEST_FENCE
                )
                rejection = self._reject(
                    code,
                    "fragment arrived after request terminal or cancellation",
                    now,
                    pending.request_uid,
                )
                return SectionDecision(False, record or self._orphan_record(section_uid), None, rejection)

            pending.append(chunk)
            if pending.received_bytes > pending.expected_size:
                self.sections.discard(section_uid)
                self._fail_record(
                    record,
                    ErrorCode.INCOMPLETE_SECTION,
                    "header section exceeded its declared length",
                    now,
                )
                rejection = self._reject(
                    ErrorCode.INCOMPLETE_SECTION,
                    "header section length overflow",
                    now,
                    record.request_uid,
                )
                return SectionDecision(False, record, None, rejection)

            if not pending.complete:
                return pending
            return self._complete_section(pending, record, now)

    def _orphan_record(self, section_uid: str) -> RequestRecord:
        envelope = RequestEnvelope(
            request_uid=f"orphan-{section_uid}",
            client_conn_id="unknown",
            tenant_id="unknown",
            migration_generation=0,
            stream_id=-1,
            ingress_edge_id="unknown",
            occupancy_epoch=0,
            qpack_epoch=0,
            capacity_generation=0,
            created_at=0.0,
            headers=HeaderSet("", "", "", ""),
        )
        return RequestRecord(envelope=envelope)

    def accept_section_wire(
        self, request_uid: str, wire: bytes, now: float
    ) -> SectionDecision:
        with self._lock:
            record = self._require_record(request_uid, now)
            if record.is_terminal:
                rejection = self._reject(
                    ErrorCode.LATE_FRAGMENT,
                    "section submitted for terminal request",
                    now,
                    request_uid,
                )
                return SectionDecision(False, record, None, rejection)
            self.begin_section(record, len(wire), now)
            pending = self.sections.require(record.section_uid)
            result = self.feed_section_fragment(record.section_uid, wire, now)
            if isinstance(result, PendingSection):
                raise RuntimeError("full wire did not complete section")
            return result

    def accept_encoded_section(
        self, record: RequestRecord, encoded: EncodedSection, now: float
    ) -> SectionDecision:
        return self.accept_section_wire(record.request_uid, encoded.wire, now)

    def _complete_section(
        self, pending: PendingSection, record: RequestRecord, now: float
    ) -> SectionDecision:
        self.sections.discard(pending.section_uid)
        context = self.contexts.get(pending.context_key)
        if context is None or pending.qpack_epoch != context.epoch:
            self._fail_record(
                record,
                ErrorCode.QPACK_EPOCH_FENCE,
                f"section epoch {pending.qpack_epoch} does not match current "
                f"context epoch {context.epoch if context else 'missing'}",
                now,
            )
            rejection = self._reject(
                ErrorCode.QPACK_EPOCH_FENCE,
                "stale QPACK context epoch cannot decode current section",
                now,
                record.request_uid,
                component="qpack",
            )
            self._deactivate_occupancy(record)
            return SectionDecision(False, record, None, rejection)

        try:
            decoded = decode_section(pending.wire(), context.table)
        except QpackError as error:
            self._fail_record(record, error.code, error.detail, now)
            rejection = self._reject(
                error.code, error.detail, now, record.request_uid, component="qpack"
            )
            self._deactivate_occupancy(record)
            return SectionDecision(False, record, None, rejection)

        expected = record.envelope.headers.core_tuple()
        actual = decoded.core_tuple()
        if actual != expected or decoded.tenant_id != record.envelope.tenant_id:
            detail = (
                f"decoded identity {actual!r} != bound request identity {expected!r}"
            )
            self._fail_record(
                record, ErrorCode.HEADER_IDENTITY_MISMATCH, detail, now
            )
            rejection = self._reject(
                ErrorCode.HEADER_IDENTITY_MISMATCH,
                detail,
                now,
                record.request_uid,
                component="identity",
            )
            self.invariant_violations.append(rejection)
            self.counters.increment("contaminated_headers_blocked")
            self._deactivate_occupancy(record)
            return SectionDecision(False, record, decoded, rejection)

        record.state = RequestState.HEADERS_COMPLETE
        record.updated_at = now
        self.counters.increment("sections_decoded")
        self._record_ack(
            section_uid=pending.section_uid,
            request_uid=record.request_uid,
            client_conn_id=record.envelope.client_conn_id,
            stream_id=record.envelope.stream_id,
            qpack_epoch=pending.qpack_epoch,
            now=now,
            kind="section_ack",
        )
        return SectionDecision(True, record, decoded, None)

    def _record_ack(
        self,
        *,
        section_uid: str,
        request_uid: str,
        client_conn_id: str,
        stream_id: int,
        qpack_epoch: int,
        now: float,
        kind: str,
    ) -> AckRecord | None:
        ack_uid = self._identifier("ack")
        ack = AckRecord(
            ack_uid=ack_uid,
            section_uid=section_uid,
            request_uid=request_uid,
            client_conn_id=client_conn_id,
            stream_id=stream_id,
            qpack_epoch=qpack_epoch,
            created_at=now,
            kind=kind,
        )
        try:
            self.acks.add(ack_uid, ack, size=ack.memory_size())
            self.counters.increment(f"ack_{kind}_recorded")
            return ack
        except LimitExceeded:
            self.counters.increment("ack_capacity_rejections")
            return None

    def handle_delayed_ack(
        self,
        *,
        section_uid: str,
        request_uid: str,
        client_conn_id: str,
        stream_id: int,
        qpack_epoch: int,
        now: float,
    ) -> Rejection | None:
        with self._lock:
            record = self.requests.get(request_uid)
            if record is None:
                return self._reject(
                    ErrorCode.UNKNOWN_REQUEST,
                    "delayed ACK references unknown request",
                    now,
                    request_uid,
                    component="qpack-ack",
                )
            if qpack_epoch != record.envelope.qpack_epoch:
                return self._reject(
                    ErrorCode.QPACK_EPOCH_FENCE,
                    "delayed ACK belongs to an old QPACK epoch",
                    now,
                    request_uid,
                    component="qpack-ack",
                )
            if record.state == RequestState.CANCELED:
                return self._reject(
                    ErrorCode.LATE_FRAGMENT,
                    "ACK for canceled request cannot revive it",
                    now,
                    request_uid,
                    component="qpack-ack",
                )
            record.section_acknowledged = True
            self.counters.increment("valid_delayed_ack_accepted")
            return None

    def forward_request(
        self, record: RequestRecord, backend_id: str | None = None, now: float = 0.0
    ) -> RequestRecord:
        with self._lock:
            if record.state != RequestState.HEADERS_COMPLETE:
                raise GuardRejected(self._reject(
                    ErrorCode.QPACK_DECODE,
                    f"request {record.request_uid} is not header-complete "
                    f"({record.state})",
                    now,
                    record.request_uid,
                ))
            backend = backend_id or (
                f"backend-{record.envelope.tenant_id}-"
                f"{record.envelope.ingress_edge_id}"
            )
            if backend not in self.backends:
                self.register_backend(
                    backend, record.envelope.tenant_id,
                    record.envelope.ingress_edge_id,
                )
            record.backend_connection_id = backend
            record.state = RequestState.FORWARDED
            record.updated_at = now
            self.counters.increment("requests_forwarded")
            return record

    def complete_response(
        self, response: BackendResponse, now: float
    ) -> RequestRecord | None:
        with self._lock:
            record = self.requests.get(response.request_uid)
            if record is None:
                self._reject(
                    ErrorCode.UNKNOWN_REQUEST,
                    "backend response references unknown request",
                    now,
                    response.request_uid,
                    component="backend",
                )
                return None

            if record.state == RequestState.CANCELED:
                self._reject(
                    ErrorCode.LATE_RESPONSE,
                    "response for canceled request was discarded",
                    now,
                    record.request_uid,
                    component="backend",
                )
                return record

            if record.state == RequestState.COMPLETED:
                if record.response == response:
                    self.counters.increment("duplicate_completion_absorbed")
                    return record
                self._reject(
                    ErrorCode.DUPLICATE_COMPLETION,
                    "different response for already completed request",
                    now,
                    record.request_uid,
                    component="backend",
                )
                return record

            envelope = record.envelope
            expected_headers = envelope.headers.core_tuple()
            actual_headers = response.headers.core_tuple()
            identity_ok = (
                response.client_conn_id == envelope.client_conn_id
                and response.tenant_id == envelope.tenant_id
                and response.migration_generation == envelope.migration_generation
                and actual_headers == expected_headers
                and response.backend_connection_id == record.backend_connection_id
            )
            if not identity_ok:
                actual_identity = (
                    response.client_conn_id,
                    response.tenant_id,
                    response.migration_generation,
                    actual_headers,
                )
                detail = (
                    "backend response identity/headers do not match the bound "
                    f"request {envelope.identity_key}; response="
                    f"{actual_identity!r}"
                )
                rejection = self._reject(
                    ErrorCode.BACKEND_IDENTITY,
                    detail,
                    now,
                    record.request_uid,
                    component="backend",
                )
                self.invariant_violations.append(rejection)
                self.counters.increment("backend_identity_rejected")
                return record

            record.state = RequestState.COMPLETED
            record.terminal_at = now
            record.updated_at = now
            record.response = response
            self.latencies.record(now - record.created_at)
            self._deactivate_occupancy(record)
            self.counters.increment("responses_completed")
            return record

    def cancel_request(
        self,
        *,
        request_uid: str | None = None,
        client_conn_id: str | None = None,
        stream_id: int | None = None,
        occupancy_epoch: int | None = None,
        now: float,
        reason: str = ErrorCode.STREAM_CANCELED,
    ) -> RequestRecord | None:
        with self._lock:
            record: RequestRecord | None = None
            if request_uid is not None:
                record = self.requests.get(request_uid)
            elif client_conn_id is not None and stream_id is not None:
                occupancy = self.stream_index.get((client_conn_id, stream_id))
                if occupancy is None:
                    self._reject(
                        ErrorCode.UNKNOWN_REQUEST,
                        f"cancel for unknown stream {client_conn_id}:{stream_id}",
                        now,
                        component="cancel",
                    )
                    return None
                if occupancy_epoch is not None and occupancy_epoch != occupancy.occupancy_epoch:
                    self._reject(
                        ErrorCode.STALE_REQUEST_FENCE,
                        "cancel carries an old stream occupancy epoch",
                        now,
                        occupancy.request_uid,
                        component="cancel",
                    )
                    self._add_cancellation_tombstone(
                        client_conn_id, stream_id, occupancy_epoch,
                        occupancy.request_uid, now, "stale_cancel"
                    )
                    return self.requests.get(occupancy.request_uid)
                record = self.requests.get(occupancy.request_uid)
            else:
                raise ValueError("request_uid or stream correlation is required")

            if record is None:
                self._reject(
                    ErrorCode.UNKNOWN_REQUEST,
                    "cancel resolved to missing request record",
                    now,
                    request_uid,
                    component="cancel",
                )
                return None

            if record.is_terminal:
                self.counters.increment("cancel_after_terminal")
                return record

            record.state = RequestState.CANCELED
            record.error_code = reason
            record.error_detail = "request stream was canceled"
            record.terminal_at = now
            record.updated_at = now
            if record.section_uid and record.section_uid in self.sections:
                self.sections.discard(record.section_uid)
            self._add_cancellation_tombstone(
                record.envelope.client_conn_id,
                record.envelope.stream_id,
                record.envelope.occupancy_epoch,
                record.request_uid,
                now,
                reason,
            )
            self._deactivate_occupancy(record)
            self.latencies.record(now - record.created_at)
            self.counters.increment("requests_canceled")
            return record

    def _add_cancellation_tombstone(
        self,
        client_conn_id: str,
        stream_id: int,
        occupancy_epoch: int,
        request_uid: str,
        now: float,
        kind: str,
    ) -> AckRecord:
        tombstone = AckRecord(
            ack_uid=self._identifier("cancel"),
            section_uid="",
            request_uid=request_uid,
            client_conn_id=client_conn_id,
            stream_id=stream_id,
            qpack_epoch=occupancy_epoch,
            created_at=now,
            kind=kind,
        )
        key = f"cancel:{client_conn_id}:{stream_id}:{occupancy_epoch}"
        try:
            self.cancellations.add(key, tombstone, size=tombstone.memory_size())
        except LimitExceeded:
            self.counters.increment("cancellation_capacity_rejections")
        return tombstone

    def migrate_connection(
        self,
        client_conn_id: str,
        new_generation: int,
        edge_id: str,
        path_id: str,
        now: float,
    ) -> MigrationRecord | Rejection:
        with self._lock:
            client = self.clients.get(client_conn_id)
            if client is None:
                return self._reject(
                    ErrorCode.UNKNOWN_CLIENT,
                    f"migration for unknown client {client_conn_id}",
                    now,
                    component="migration",
                )
            if new_generation <= client.active_generation:
                return self._reject(
                    ErrorCode.STALE_MIGRATION,
                    f"migration generation {new_generation} <= active "
                    f"{client.active_generation}",
                    now,
                    component="migration",
                )
            record = MigrationRecord(
                client_conn_id=client_conn_id,
                tenant_id=client.tenant_id,
                generation=new_generation,
                edge_id=edge_id,
                path_id=path_id,
                occurred_at=now,
            )
            try:
                self.migrations.add(
                    f"{client_conn_id}:{new_generation}",
                    record,
                    size=record.memory_size(),
                )
            except LimitExceeded as error:
                self._reject(
                    ErrorCode.RESOURCE_LIMIT, str(error), now, component="migration"
                )
                raise
            client.active_generation = new_generation
            client.active_edge_id = edge_id
            client.active_path_id = path_id
            self.context(edge_id, client_conn_id)
            self.counters.increment("migrations_activated")
            return record

    def confirm_migration(
        self, client_conn_id: str, generation: int, now: float
    ) -> Rejection | None:
        with self._lock:
            client = self.clients.get(client_conn_id)
            if client is None or generation != client.active_generation:
                return self._reject(
                    ErrorCode.STALE_MIGRATION,
                    "delayed migration confirmation does not match active generation",
                    now,
                    component="migration",
                )
            self.counters.increment("migration_confirmations_accepted")
            return None

    def update_qpack_capacity(
        self, context_key: str, capacity: int, generation: int, now: float
    ) -> Rejection | QpackContext:
        with self._lock:
            context = self.contexts.get(context_key)
            if context is None:
                return self._reject(
                    ErrorCode.UNKNOWN_REQUEST,
                    f"unknown QPACK context {context_key}",
                    now,
                    component="qpack-settings",
                )
            try:
                context.update_capacity(capacity, generation)
            except Exception as error:
                if isinstance(error, LimitExceeded):
                    code = ErrorCode.RESOURCE_LIMIT
                else:
                    code = getattr(error, "code", ErrorCode.STALE_CAPACITY)
                return self._reject(
                    code, str(error), now, component="qpack-settings"
                )
            self.counters.increment("capacity_updates_applied")
            return context

    def restart_qpack_context(self, context_key: str, now: float) -> int:
        with self._lock:
            context = self.contexts[context_key]
            new_epoch = context.restart()
            affected = [
                pending for pending in self.sections.values()
                if pending.context_key == context_key
            ]
            for pending in affected:
                record = self.requests.get(pending.request_uid)
                self.sections.discard(pending.section_uid)
                if record is not None and not record.is_terminal:
                    self._fail_record(
                        record,
                        ErrorCode.QPACK_RESTART,
                        "QPACK encoder/decoder context restarted",
                        now,
                    )
                    self._deactivate_occupancy(record)
            self.counters.increment("qpack_context_restarts")
            self.counters.increment(
                "requests_failed_by_qpack_restart", len(affected)
            )
            return new_epoch

    def issue_goaway(
        self,
        edge_id: str,
        edge_epoch: int,
        last_stream_id: int,
        now: float,
        goaway_id: str | None = None,
    ) -> GoawayRecord | Rejection:
        with self._lock:
            previous = self.latest_goaway.get(edge_id)
            if previous is not None and edge_epoch < previous.edge_epoch:
                return self._reject(
                    ErrorCode.STALE_GOAWAY,
                    f"GOAWAY epoch {edge_epoch} is older than {previous.edge_epoch}",
                    now,
                    component="goaway",
                )
            record = GoawayRecord(
                edge_id=edge_id,
                edge_epoch=edge_epoch,
                goaway_id=goaway_id or self._identifier("goaway"),
                last_stream_id=last_stream_id,
                issued_at=now,
            )
            self.goaways.add(
                f"{edge_id}:{edge_epoch}:{record.goaway_id}",
                record,
                size=record.memory_size(),
            )
            self.latest_goaway[edge_id] = record
            self.counters.increment("goaways_issued")
            return record

    def sweep_deadlines(self, now: float) -> list[RequestRecord]:
        with self._lock:
            timed_out: list[RequestRecord] = []
            for record in list(self.requests.values()):
                if record.is_terminal or record.deadline_at is None:
                    continue
                if now >= record.deadline_at:
                    self._fail_record(
                        record,
                        ErrorCode.RECOVERY_DEADLINE,
                        f"no complete terminal outcome by {now:.3f}",
                        now,
                    )
                    if record.section_uid and record.section_uid in self.sections:
                        self.sections.discard(record.section_uid)
                    self._deactivate_occupancy(record)
                    self.latencies.record(now - record.created_at)
                    timed_out.append(record)
            self.counters.increment("deadline_sweeps", len(timed_out))
            return timed_out

    def _fail_record(
        self, record: RequestRecord, code: str, detail: str, now: float
    ) -> None:
        record.state = RequestState.FAILED
        record.error_code = code
        record.error_detail = detail
        record.terminal_at = now
        record.updated_at = now

    def _deactivate_occupancy(self, record: RequestRecord) -> None:
        key = (record.envelope.client_conn_id, record.envelope.stream_id)
        occupancy = self.stream_index.get(key)
        if occupancy is not None and occupancy.request_uid == record.request_uid:
            occupancy.active = False

    def terminal_records(self) -> list[RequestRecord]:
        return [record for record in self.requests.values() if record.is_terminal]

    def pending_records(self) -> list[RequestRecord]:
        return [record for record in self.requests.values() if not record.is_terminal]

    def memory_snapshot(self) -> dict[str, object]:
        with self._lock:
            tables = {
                key: context.snapshot() for key, context in sorted(self.contexts.items())
            }
            table_bytes = sum(
                int(context.table.used_bytes) for context in self.contexts.values()
            )
            table_peak = sum(
                int(context.table.peak_used_bytes) for context in self.contexts.values()
            )
            return {
                "registries": {
                    "requests": self.requests.snapshot(),
                    "pending_sections": self.sections.snapshot(),
                    "acks": self.acks.snapshot(),
                    "cancellations": self.cancellations.snapshot(),
                    "migrations": self.migrations.snapshot(),
                    "goaways": self.goaways.snapshot(),
                },
                "qpack_tables": tables,
                "qpack_table_current_bytes": table_bytes,
                "qpack_table_peak_bytes_sum": table_peak,
                "active_stream_occupancies": sum(
                    1 for occupancy in self.stream_index.values() if occupancy.active
                ),
                "client_connections": len(self.clients),
                "backend_connections": len(self.backends),
            }

    def counter_snapshot(self) -> dict[str, int]:
        return self.counters.snapshot()
