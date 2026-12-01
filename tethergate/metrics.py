"""Small dependency-free metrics registry.

The counters are intentionally process-local. Prometheus scrapes the daemon
directly, and a restart resets the series, which is normal for this kind of
short-lived operational counter.
"""

from __future__ import annotations

import threading


def _esc(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')


def _labels(values: dict[str, str] | None) -> str:
    if not values:
        return ""
    body = ",".join(f'{key}="{_esc(value)}"' for key, value in sorted(values.items()))
    return "{" + body + "}"


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._hist: dict[tuple[str, tuple[tuple[str, str], ...]], list[float]] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}

    def inc(
        self, name: str, amount: float = 1, labels: dict[str, str] | None = None
    ) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0.0) + amount

    def observe(
        self, name: str, value: float, labels: dict[str, str] | None = None
    ) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        value = float(value)
        with self._lock:
            current = self._hist.get(key)
            if current is None:
                self._hist[key] = [1.0, value, value, value]
            else:
                current[0] += 1
                current[1] += value
                current[2] = min(current[2], value)
                current[3] = max(current[3], value)

    def gauge(
        self, name: str, value: float, labels: dict[str, str] | None = None
    ) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._gauges[key] = float(value)

    @staticmethod
    def _entry(entries: dict[str, object], name: str, labels: dict[str, str]) -> str:
        if name not in entries:
            return name
        suffix = "|".join(f"{key}={labels[key]}" for key in sorted(labels))
        return f"{name}{{{suffix}}}" if suffix else name

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            counters: dict[str, object] = {}
            for (name, labels), value in self._counters.items():
                counters[self._entry(counters, name, dict(labels))] = {
                    "labels": dict(labels),
                    "value": value,
                }
            histograms: dict[str, object] = {}
            for (name, labels), values in self._hist.items():
                histograms[self._entry(histograms, name, dict(labels))] = {
                    "labels": dict(labels),
                    "count": int(values[0]),
                    "sum": values[1],
                    "min": values[2],
                    "max": values[3],
                }
            gauges: dict[str, object] = {}
            for (name, labels), value in self._gauges.items():
                gauges[self._entry(gauges, name, dict(labels))] = {
                    "labels": dict(labels),
                    "value": value,
                }
        return {"counters": counters, "histograms": histograms, "gauges": gauges}

    def render(self) -> str:
        lines: list[str] = []
        with self._lock:
            counters = list(self._counters.items())
            histograms = list(self._hist.items())
            gauges = list(self._gauges.items())
        for (name, labels), value in sorted(gauges):
            lines.append(f"{name}{_labels(dict(labels))} {value:g}")
        for (name, labels), value in sorted(counters):
            lines.append(f"{name}{_labels(dict(labels))} {value:g}")
        for (name, labels), values in sorted(histograms):
            label_text = _labels(dict(labels))
            lines.append(f"{name}_count{label_text} {int(values[0])}")
            lines.append(f"{name}_sum{label_text} {values[1]:g}")
        return "\n".join(lines) + ("\n" if lines else "")
