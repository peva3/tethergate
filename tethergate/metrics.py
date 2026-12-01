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
        with self._lock:
            self._hist.setdefault(key, []).append(float(value))

    def gauge(
        self, name: str, value: float, labels: dict[str, str] | None = None
    ) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._gauges[key] = float(value)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            counters = {
                name: {
                    "labels": dict(labels),
                    "value": value,
                }
                for (name, labels), value in self._counters.items()
            }
            histograms = {
                name: {
                    "labels": dict(labels),
                    "count": len(values),
                    "sum": sum(values),
                }
                for (name, labels), values in self._hist.items()
            }
            gauges = {
                name: {"labels": dict(labels), "value": value}
                for (name, labels), value in self._gauges.items()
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
            lines.append(f"{name}_count{label_text} {len(values)}")
            lines.append(f"{name}_sum{label_text} {sum(values):g}")
        return "\n".join(lines) + ("\n" if lines else "")
