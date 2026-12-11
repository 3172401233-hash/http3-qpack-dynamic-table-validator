"""A small QPACK-inspired dynamic-table codec used by the deterministic model.

This is not a wire-compatible QPACK implementation.  It preserves the state
boundaries that matter for the incident: monotonic insert indices, capacity
eviction, required insert counts, per-context epochs, section acknowledgements
and stream cancellation.  The framing is intentionally simple so tests can
construct partial sections and stale references directly.
"""

from __future__ import annotations

from dataclasses import dataclass

from .bounded import LimitExceeded
from .model import ErrorCode, GuardLimits, HeaderSet


class QpackError(RuntimeError):
    code = ErrorCode.QPACK_DECODE

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class QpackWireError(QpackError):
    def __init__(self, detail: str) -> None:
        super().__init__(ErrorCode.QPACK_DECODE, detail)


class StaleCapacity(QpackError):
    code = ErrorCode.STALE_CAPACITY

    def __init__(self, generation: int, current: int) -> None:
        super().__init__(
            ErrorCode.STALE_CAPACITY,
            f"capacity generation {generation} <= current {current}",
        )


STATIC_TABLE: tuple[tuple[str, str], ...] = (
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":scheme", "https"),
    ("content-type", "application/json"),
    ("accept", "*/*"),
    ("user-agent", "http3-qpack-guard/1.0"),
)

DYNAMIC_FIELD_NAMES = frozenset({"cookie", "traceparent", "tenant-id", "x-tenant-id"})


def encode_varint(value: int, prefix_bits: int) -> bytes:
    """Encode an integer using the QPACK-style prefix/base-128 form."""

    if value < 0:
        raise ValueError("integer must be non-negative")
    prefix_max = (1 << prefix_bits) - 1
    if value < prefix_max:
        return bytes((value,))

    output = bytearray((prefix_max,))
    remaining = value - prefix_max
    while True:
        byte = remaining & 0x7F
        remaining >>= 7
        if remaining:
            output.append(byte | 0x80)
        else:
            output.append(byte)
            return bytes(output)


def decode_varint(data: bytes, position: int, prefix_bits: int) -> tuple[int, int]:
    if position >= len(data):
        raise QpackWireError("truncated QPACK integer")
    first = data[position]
    position += 1
    prefix_mask = (1 << prefix_bits) - 1
    value = first & prefix_mask
    if value < prefix_mask:
        return value, position

    shift = 0
    remainder = 0
    while True:
        if position >= len(data):
            raise QpackWireError("truncated QPACK continuation integer")
        byte = data[position]
        position += 1
        remainder |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return prefix_mask + remainder, position
        shift += 7
        if shift > 63:
            raise QpackWireError("QPACK integer is too large")


def entry_size(name: str, value: str) -> int:
    # RFC 9204 dynamic table entry size includes 32 octets of overhead.
    return len(name.encode("utf-8")) + len(value.encode("utf-8")) + 32


@dataclass(frozen=True)
class TableEntry:
    absolute_index: int
    name: str
    value: str
    size: int


class QpackDynamicTable:
    """FIFO dynamic table with byte and entry-count caps."""

    def __init__(self, capacity_bytes: int, max_entries: int) -> None:
        if capacity_bytes < 0 or max_entries <= 0:
            raise ValueError("invalid QPACK table limits")
        self.capacity_bytes = capacity_bytes
        self.max_entries = max_entries
        self.max_capacity_bytes = capacity_bytes
        self._entries: list[TableEntry] = []
        self._by_index: dict[int, TableEntry] = {}
        self.used_bytes = 0
        self.next_absolute_index = 0
        self.insert_count = 0
        self.eviction_count = 0
        self.peak_used_bytes = 0
        self.peak_entries = 0

    def set_hard_capacity(self, max_bytes: int) -> None:
        self.max_capacity_bytes = max_bytes
        if self.capacity_bytes > max_bytes:
            self.set_capacity(max_bytes)

    def set_capacity(self, capacity_bytes: int) -> None:
        if capacity_bytes < 0:
            raise QpackError(ErrorCode.QPACK_DECODE, "negative table capacity")
        if capacity_bytes > self.max_capacity_bytes:
            raise LimitExceeded(
                "qpack_table",
                len(self._entries),
                self.max_entries,
                capacity_bytes,
                self.max_capacity_bytes,
            )
        self.capacity_bytes = capacity_bytes
        self._evict_to_fit()
        self.peak_used_bytes = max(self.peak_used_bytes, self.used_bytes)
        self.peak_entries = max(self.peak_entries, len(self._entries))

    def _evict_to_fit(self, required_bytes: int = 0) -> None:
        while self._entries and (
            self.used_bytes + required_bytes > self.capacity_bytes
            or len(self._entries) >= self.max_entries
        ):
            oldest = self._entries.pop(0)
            self._by_index.pop(oldest.absolute_index, None)
            self.used_bytes -= oldest.size
            self.eviction_count += 1

    def insert(self, name: str, value: str) -> TableEntry | None:
        size = entry_size(name, value)
        if size > self.capacity_bytes:
            raise QpackError(
                ErrorCode.TABLE_TOO_LARGE,
                f"entry {name!r} size {size} exceeds capacity {self.capacity_bytes}",
            )
        self._evict_to_fit(size)
        entry = TableEntry(
            absolute_index=self.next_absolute_index,
            name=name,
            value=value,
            size=size,
        )
        self.next_absolute_index += 1
        self.insert_count += 1
        self._entries.append(entry)
        self._by_index[entry.absolute_index] = entry
        self.used_bytes += size
        self.peak_used_bytes = max(self.peak_used_bytes, self.used_bytes)
        self.peak_entries = max(self.peak_entries, len(self._entries))
        return entry

    def get_absolute(self, index: int) -> TableEntry:
        entry = self._by_index.get(index)
        if entry is None:
            raise QpackError(
                ErrorCode.MISSING_TABLE_ENTRY,
                f"dynamic absolute index {index} is absent or evicted",
            )
        return entry

    def snapshot(self) -> dict[str, int]:
        return {
            "capacity_bytes": self.capacity_bytes,
            "max_capacity_bytes": self.max_capacity_bytes,
            "entries": len(self._entries),
            "max_entries": self.max_entries,
            "used_bytes": self.used_bytes,
            "peak_used_bytes": self.peak_used_bytes,
            "peak_entries": self.peak_entries,
            "insert_count": self.insert_count,
            "eviction_count": self.eviction_count,
            "next_absolute_index": self.next_absolute_index,
        }


@dataclass(frozen=True)
class QpackOperation:
    kind: str
    name: str = ""
    value: str = ""
    index: int = -1


@dataclass(frozen=True)
class EncodedSection:
    section_uid: str
    context_key: str
    context_epoch: int
    capacity_generation: int
    required_insert_count: int
    base_index: int
    operations: tuple[QpackOperation, ...]
    wire: bytes

    @property
    def wire_size(self) -> int:
        return len(self.wire)


class QpackContext:
    """One encoder/decoder context for one edge and one client connection."""

    def __init__(
        self,
        context_key: str,
        edge_id: str,
        client_conn_id: str,
        limits: GuardLimits,
        initial_capacity: int | None = None,
    ) -> None:
        self.context_key = context_key
        self.edge_id = edge_id
        self.client_conn_id = client_conn_id
        self.limits = limits
        self.epoch = 0
        self.capacity_generation = 0
        initial = limits.qpack_table_bytes if initial_capacity is None else initial_capacity
        self.table = QpackDynamicTable(initial, limits.qpack_table_entries)
        self.table.set_hard_capacity(limits.qpack_table_bytes)

    def restart(self) -> int:
        self.epoch += 1
        self.capacity_generation = 0
        capacity = self.table.capacity_bytes
        self.table = QpackDynamicTable(capacity, self.limits.qpack_table_entries)
        self.table.set_hard_capacity(self.limits.qpack_table_bytes)
        return self.epoch

    def update_capacity(self, capacity: int, generation: int) -> None:
        if generation <= self.capacity_generation:
            raise StaleCapacity(generation, self.capacity_generation)
        self.capacity_generation = generation
        self.table.set_capacity(capacity)

    def snapshot(self) -> dict[str, object]:
        return {
            "context_key": self.context_key,
            "edge_id": self.edge_id,
            "client_conn_id": self.client_conn_id,
            "epoch": self.epoch,
            "capacity_generation": self.capacity_generation,
            "table": self.table.snapshot(),
        }


def _encode_operation(operation: QpackOperation, output: bytearray) -> None:
    if operation.kind == "literal":
        name = operation.name.encode("utf-8")
        value = operation.value.encode("utf-8")
        output.append(0x01)
        output.extend(encode_varint(len(name), 6))
        output.extend(name)
        output.extend(encode_varint(len(value), 7))
        output.extend(value)
    elif operation.kind == "dynamic":
        output.append(0x02)
        output.extend(encode_varint(operation.index, 6))
    elif operation.kind == "static":
        output.append(0x03)
        output.extend(encode_varint(operation.index, 6))
    else:
        raise QpackWireError(f"unknown QPACK operation {operation.kind!r}")


def encode_section(
    headers: HeaderSet,
    table: QpackDynamicTable,
    *,
    section_uid: str,
    context_key: str,
    context_epoch: int,
    capacity_generation: int,
    use_dynamic_table: bool = True,
) -> EncodedSection:
    operations: list[QpackOperation] = []
    wire = bytearray()

    for name, value in headers.items():
        operation: QpackOperation | None = None
        if use_dynamic_table and name.lower() in DYNAMIC_FIELD_NAMES:
            try:
                entry = table.insert(name.lower(), value)
                if entry is not None:
                    operation = QpackOperation("dynamic", index=entry.absolute_index)
            except QpackError as error:
                if error.code != ErrorCode.TABLE_TOO_LARGE:
                    raise
        if operation is None:
            operation = QpackOperation("literal", name=name, value=value)
        operations.append(operation)

    if use_dynamic_table and any(
        operation.kind == "dynamic"
        and operation.index not in table._by_index
        for operation in operations
    ):
        # Later inserts may have evicted an earlier reference while encoding
        # one section.  Emit a complete literal section instead of a dangling
        # reference set.
        return encode_section(
            headers,
            table,
            section_uid=section_uid,
            context_key=context_key,
            context_epoch=context_epoch,
            capacity_generation=capacity_generation,
            use_dynamic_table=False,
        )

    required_insert_count = table.next_absolute_index
    base_index = max(0, table.next_absolute_index - 1)
    wire.extend(encode_varint(required_insert_count, 8))
    wire.extend(encode_varint(base_index, 7))
    for operation in operations:
        _encode_operation(operation, wire)

    return EncodedSection(
        section_uid=section_uid,
        context_key=context_key,
        context_epoch=context_epoch,
        capacity_generation=capacity_generation,
        required_insert_count=required_insert_count,
        base_index=base_index,
        operations=tuple(operations),
        wire=bytes(wire),
    )


def decode_section(wire: bytes, table: QpackDynamicTable) -> HeaderSet:
    position = 0
    required_insert_count, position = decode_varint(wire, position, 8)
    _base_index, position = decode_varint(wire, position, 7)
    if required_insert_count > table.next_absolute_index:
        raise QpackError(
            ErrorCode.INCOMPLETE_SECTION,
            f"required insert count {required_insert_count} exceeds table "
            f"insert count {table.next_absolute_index}",
        )

    items: list[tuple[str, str]] = []
    while position < len(wire):
        tag = wire[position]
        position += 1
        if tag == 0x01:
            name_length, position = decode_varint(wire, position, 6)
            name = wire[position:position + name_length].decode("utf-8")
            position += name_length
            value_length, position = decode_varint(wire, position, 7)
            value = wire[position:position + value_length].decode("utf-8")
            position += value_length
            items.append((name, value))
        elif tag == 0x02:
            index, position = decode_varint(wire, position, 6)
            entry = table.get_absolute(index)
            items.append((entry.name, entry.value))
        elif tag == 0x03:
            index, position = decode_varint(wire, position, 6)
            if index >= len(STATIC_TABLE):
                raise QpackWireError(f"static index {index} is out of range")
            name, value = STATIC_TABLE[index]
            items.append((name, value))
        else:
            raise QpackWireError(f"unknown section operation tag 0x{tag:02x}")

    if position != len(wire):
        raise QpackWireError("section has trailing bytes")
    return HeaderSet.from_items(items)


def encode_section_ack(stream_id: int) -> bytes:
    return b"\x80" + encode_varint(stream_id, 7)


def encode_stream_cancellation(stream_id: int) -> bytes:
    return b"\x81" + encode_varint(stream_id, 7)
