"""Small deterministic statistics helpers."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable


def percentile(values: Iterable[float], quantile: float) -> float:
    samples = sorted(float(value) for value in values)
    if not samples:
        return 0.0
    if quantile <= 0:
        return samples[0]
    if quantile >= 1:
        return samples[-1]
    position = (len(samples) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(samples) - 1)
    fraction = position - lower
    return samples[lower] * (1.0 - fraction) + samples[upper] * fraction


class CounterSet:
    def __init__(self) -> None:
        self._values: dict[str, int] = defaultdict(int)

    def increment(self, name: str, amount: int = 1) -> int:
        self._values[name] += amount
        return self._values[name]

    def get(self, name: str, default: int = 0) -> int:
        return self._values.get(name, 0)

    def snapshot(self) -> dict[str, int]:
        return dict(self._values)


class LatencyStats:
    def __init__(self) -> None:
        self.samples: list[float] = []

    def record(self, value_seconds: float) -> None:
        self.samples.append(float(value_seconds))

    def count(self) -> int:
        return len(self.samples)

    def p50(self) -> float:
        return percentile(self.samples, 0.50)

    def p99(self) -> float:
        return percentile(self.samples, 0.99)

    def max(self) -> float:
        return max(self.samples, default=0.0)

    def snapshot(self) -> dict[str, float | int]:
        return {
            "count": self.count(),
            "p50_s": self.p50(),
            "p99_s": self.p99(),
            "max_s": self.max(),
        }
