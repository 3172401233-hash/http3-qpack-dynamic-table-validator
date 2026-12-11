"""Immutable identities and mutable request state for the HTTP/3 guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from collections.abc import Iterable
from typing import Any


class RequestState:
    NEW = "new"
    HEADERS_PENDING = "headers_pending"
    HEADERS_COMPLETE = "headers_complete"
    FORWARDED = "forwarded"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"


TERMINAL_STATES = frozenset(
    {RequestState.COMPLETED, RequestState.FAILED, RequestState.CANCELED}
)


class ErrorCode:
    UNKNOWN_CLIENT = "unknown_client_connection"
    UNKNOWN_REQUEST = "unknown_request"
    STREAM_ID_IN_USE = "stream_id_in_use"
    CROSS_TENANT_IDENTITY = "cross_tenant_identity"
    HEADER_IDENTITY_MISMATCH = "header_identity_mismatch"
    STALE_REQUEST_FENCE = "stale_request_fence"
    STALE_MIGRATION = "stale_migration_generation"
    STALE_CAPACITY = "stale_settings_capacity"
    STALE_GOAWAY = "stale_goaway_generation"
    QPACK_EPOCH_FENCE = "qpack_context_epoch_fence"
    QPACK_RESTART = "qpack_context_restarted"
    QPACK_DECODE = "qpack_decode_error"
    INCOMPLETE_SECTION = "incomplete_header_section"
    MISSING_TABLE_ENTRY = "missing_dynamic_table_entry"
    TABLE_TOO_LARGE = "dynamic_table_entry_too_large"
    GOAWAY_REJECTED = "goaway_stream_rejected"
    STREAM_CANCELED = "stream_canceled"
    LATE_FRAGMENT = "late_fragment_after_cancel"
    LATE_RESPONSE = "late_response_for_terminal_request"
    BACKEND_IDENTITY = "backend_response_identity_mismatch"
    RECOVERY_DEADLINE = "recovery_deadline_exceeded"
    RESOURCE_LIMIT = "memory_limit_exceeded"
    DUPLICATE_COMPLETION = "duplicate_completion"


@dataclass(frozen=True)
class GuardLimits:
    qpack_table_bytes: int = 65_536
    qpack_table_entries: int = 2_048
    pending_sections: int = 512
    pending_section_bytes: int = 524_288
    pending_acks: int = 2_048
    pending_ack_bytes: int = 131_072
    cancellation_records: int = 2_048
    cancellation_bytes: int = 131_072
    migration_records: int = 512
    migration_bytes: int = 262_144
    request_records: int = 8_192
    request_bytes: int = 8 * 1024 * 1024
    goaway_records: int = 128
    recovery_limit_s: float = 2.0
    throughput_floor: float = 0.80
    p99_increase_limit: float = 0.10


@dataclass(frozen=True)
class HeaderSet:
    """Canonical request/response fields that must travel together."""

    authority: str
    tenant_id: str
    cookie: str
    trace_id: str
    extra: tuple[tuple[str, str], ...] = ()

    def items(self) -> tuple[tuple[str, str], ...]:
        return (
            (":authority", self.authority),
            ("tenant-id", self.tenant_id),
            ("cookie", self.cookie),
            ("traceparent", self.trace_id),
            *self.extra,
        )

    @classmethod
    def from_items(cls, items: Iterable[tuple[str, str]]) -> "HeaderSet":
        normalized = [(str(name).lower(), str(value)) for name, value in items]
        values = dict(normalized)
        reserved = {
            ":authority",
            "host",
            "tenant-id",
            "x-tenant-id",
            "cookie",
            "traceparent",
            "x-trace-id",
        }
        extra = tuple((name, value) for name, value in normalized if name not in reserved)
        authority = values.get(":authority", values.get("host", ""))
        tenant = values.get("tenant-id", values.get("x-tenant-id", ""))
        trace = values.get("traceparent", values.get("x-trace-id", ""))
        return cls(
            authority=authority,
            tenant_id=tenant,
            cookie=values.get("cookie", ""),
            trace_id=trace,
            extra=extra,
        )

    def core_tuple(self) -> tuple[str, str, str, str]:
        return (self.authority, self.tenant_id, self.cookie, self.trace_id)


@dataclass
class ClientConnection:
    client_conn_id: str
    tenant_id: str
    authority: str
    active_generation: int = 0
    active_edge_id: str = ""
    active_path_id: str = "path-0"
    registered_at: float = 0.0


@dataclass(frozen=True)
class RequestEnvelope:
    request_uid: str
    client_conn_id: str
    tenant_id: str
    migration_generation: int
    stream_id: int
    ingress_edge_id: str
    occupancy_epoch: int
    qpack_epoch: int
    capacity_generation: int
    created_at: float
    headers: HeaderSet

    @property
    def identity_key(self) -> tuple[str, str, int]:
        return (self.client_conn_id, self.tenant_id, self.migration_generation)

    @property
    def correlation_key(self) -> tuple[str, int, int]:
        return (self.client_conn_id, self.stream_id, self.occupancy_epoch)


@dataclass
class RequestRecord:
    envelope: RequestEnvelope
    state: str = RequestState.NEW
    created_at: float = 0.0
    updated_at: float = 0.0
    terminal_at: float | None = None
    deadline_at: float | None = None
    error_code: str | None = None
    error_detail: str | None = None
    backend_connection_id: str | None = None
    section_uid: str | None = None
    section_acknowledged: bool = False
    response: "BackendResponse | None" = None
    attempts: int = 1

    @property
    def request_uid(self) -> str:
        return self.envelope.request_uid

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    @property
    def completion_latency_s(self) -> float | None:
        if self.terminal_at is None:
            return None
        return max(0.0, self.terminal_at - self.created_at)

    def memory_size(self) -> int:
        return estimate_request(self)


def estimate_request(record: RequestRecord) -> int:
    envelope = record.envelope
    headers = envelope.headers
    total = 256
    for text in (
        envelope.request_uid,
        envelope.client_conn_id,
        envelope.tenant_id,
        envelope.ingress_edge_id,
        headers.authority,
        headers.cookie,
        headers.trace_id,
        record.error_detail or "",
        record.backend_connection_id or "",
        record.section_uid or "",
    ):
        total += len(text.encode("utf-8")) + 49
    total += sum(
        len(name.encode()) + len(value.encode()) + 49
        for name, value in headers.extra
    )
    return total


@dataclass
class PendingSection:
    section_uid: str
    request_uid: str
    client_conn_id: str
    stream_id: int
    occupancy_epoch: int
    context_key: str
    qpack_epoch: int
    capacity_generation: int
    expected_size: int
    chunks: list[bytes] = field(default_factory=list)
    received_bytes: int = 0
    created_at: float = 0.0

    @property
    def complete(self) -> bool:
        return self.received_bytes >= self.expected_size

    def append(self, chunk: bytes) -> None:
        if not chunk:
            return
        self.chunks.append(bytes(chunk))
        self.received_bytes += len(chunk)

    def wire(self) -> bytes:
        return b"".join(self.chunks)

    def memory_size(self) -> int:
        return 512 + self.received_bytes + sum(
            len(item) for item in self.chunks
        )


@dataclass(frozen=True)
class MigrationRecord:
    client_conn_id: str
    tenant_id: str
    generation: int
    edge_id: str
    path_id: str
    occurred_at: float

    def memory_size(self) -> int:
        return 256 + sum(
            len(value.encode())
            for value in (
                self.client_conn_id,
                self.tenant_id,
                self.edge_id,
                self.path_id,
            )
        )


@dataclass(frozen=True)
class GoawayRecord:
    edge_id: str
    edge_epoch: int
    goaway_id: str
    last_stream_id: int
    issued_at: float

    def memory_size(self) -> int:
        return 128 + len(self.edge_id) + len(self.goaway_id)


@dataclass(frozen=True)
class AckRecord:
    ack_uid: str
    section_uid: str
    request_uid: str
    client_conn_id: str
    stream_id: int
    qpack_epoch: int
    created_at: float
    kind: str = "section_ack"

    def memory_size(self) -> int:
        return 192 + sum(
            len(value.encode())
            for value in (
                self.ack_uid,
                self.section_uid,
                self.request_uid,
                self.client_conn_id,
                self.kind,
            )
        )


@dataclass(frozen=True)
class BackendConnection:
    backend_id: str
    tenant_id: str
    edge_id: str
    epoch: int
    healthy: bool = True


@dataclass(frozen=True)
class BackendResponse:
    request_uid: str
    client_conn_id: str
    tenant_id: str
    migration_generation: int
    backend_connection_id: str
    status: int
    headers: HeaderSet
    received_at: float


@dataclass(frozen=True)
class Rejection:
    code: str
    detail: str
    at: float
    request_uid: str | None = None
    component: str = "guard"


@dataclass
class GuardSnapshot:
    counters: dict[str, int]
    memory: dict[str, dict[str, object]]
    rejection_count: int
    completed: int
    failed: int
    canceled: int
    pending: int


AnyEvent = dict[str, Any]
