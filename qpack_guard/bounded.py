"""Bounded in-memory containers used by every long-lived validator state."""

from __future__ import annotations

import sys
from collections.abc import Callable, Iterable
from typing import Generic, TypeVar

K = TypeVar("K")
V = TypeVar("V")


class LimitExceeded(RuntimeError):
    """Raised when a state table reaches an entry or byte budget."""

    def __init__(self, name: str, used_entries: int, max_entries: int,
                 used_bytes: int, max_bytes: int) -> None:
        super().__init__(
            f"{name} limit exceeded: entries {used_entries}/{max_entries}, "
            f"bytes {used_bytes}/{max_bytes}"
        )
        self.name = name
        self.used_entries = used_entries
        self.max_entries = max_entries
        self.used_bytes = used_bytes
        self.max_bytes = max_bytes


def estimate_size(value: object, seen: set[int] | None = None) -> int:
    """Estimate Python object and payload memory for accounting."""

    if seen is None:
        seen = set()
    marker = id(value)
    if marker in seen:
        return 0
    seen.add(marker)

    if isinstance(value, (str, bytes, bytearray, memoryview)):
        return sys.getsizeof(value)
    if isinstance(value, dict):
        total = sys.getsizeof(value)
        for key, item in value.items():
            total += estimate_size(key, seen) + estimate_size(item, seen)
        return total
    if isinstance(value, (list, tuple, set, frozenset)):
        total = sys.getsizeof(value)
        for item in value:
            total += estimate_size(item, seen)
        return total
    fields = getattr(type(value), "__dataclass_fields__", None)
    if fields:
        total = sys.getsizeof(value)
        for field_name in fields:
            total += estimate_size(getattr(value, field_name), seen)
        return total
    return sys.getsizeof(value)


class BoundedRegistry(Generic[K, V]):
    """Dictionary with hard entry and estimated-byte caps.

    Active request and correlation state is never silently evicted.  Callers
    must remove terminal records or receive :class:`LimitExceeded`, which maps
    to an explicit fail-closed response in the proxy model.
    """

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int,
        size_fn: Callable[[V], int] | None = None,
    ) -> None:
        if max_entries <= 0 or max_bytes <= 0:
            raise ValueError("bounded registry caps must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._size_fn = size_fn
        self._values: dict[K, V] = {}
        self._sizes: dict[K, int] = {}
        self._bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.rejected_puts = 0

    def _item_size(self, key: K, value: V, size: int | None) -> int:
        if size is not None:
            return max(0, size)
        if self._size_fn is not None:
            return max(0, self._size_fn(value))
        return estimate_size(value) + len(str(key).encode("utf-8"))

    def add(
        self,
        key: K,
        value: V,
        size: int | None = None,
        *,
        replace: bool = False,
    ) -> V:
        item_size = self._item_size(key, value, size)
        if key in self._values:
            if not replace:
                raise KeyError(f"{self.name} already contains {key!r}")
            self._release(key)

        projected_entries = len(self._values) + 1
        projected_bytes = self._bytes + item_size
        if projected_entries > self.max_entries or projected_bytes > self.max_bytes:
            self.rejected_puts += 1
            raise LimitExceeded(
                self.name,
                projected_entries,
                self.max_entries,
                projected_bytes,
                self.max_bytes,
            )

        self._values[key] = value
        self._sizes[key] = item_size
        self._bytes += item_size
        self.peak_entries = max(self.peak_entries, len(self._values))
        self.peak_bytes = max(self.peak_bytes, self._bytes)
        return value

    def _release(self, key: K) -> int:
        size = self._sizes.pop(key, 0)
        self._values.pop(key, None)
        self._bytes = max(0, self._bytes - size)
        return size

    def get(self, key: K, default: V | None = None) -> V | None:
        return self._values.get(key, default)

    def require(self, key: K) -> V:
        try:
            return self._values[key]
        except KeyError as exc:
            raise KeyError(f"{self.name} missing {key!r}") from exc

    def pop(self, key: K) -> V:
        value = self._values[key]
        self._release(key)
        return value

    def discard(self, key: K) -> None:
        self._release(key)

    def clear(self) -> None:
        self._values.clear()
        self._sizes.clear()
        self._bytes = 0

    def keys(self) -> Iterable[K]:
        return self._values.keys()

    def values(self) -> Iterable[V]:
        return self._values.values()

    def items(self) -> Iterable[tuple[K, V]]:
        return self._values.items()

    def __contains__(self, key: object) -> bool:
        return key in self._values

    def __len__(self) -> int:
        return len(self._values)

    @property
    def bytes_used(self) -> int:
        return self._bytes

    def snapshot(self) -> dict[str, object]:
        return {
            "name": self.name,
            "entries": len(self._values),
            "max_entries": self.max_entries,
            "bytes": self._bytes,
            "max_bytes": self.max_bytes,
            "peak_entries": self.peak_entries,
            "peak_bytes": self.peak_bytes,
            "rejected_puts": self.rejected_puts,
        }
