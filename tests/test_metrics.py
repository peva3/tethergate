from tethergate.metrics import Metrics


def test_metrics_render_counters_histograms_and_gauges():
    metrics = Metrics()
    metrics.inc("tethergate_exec_total", labels={"node": "node-a", "outcome": "ok"})
    metrics.observe("tethergate_exec_duration_seconds", 0.25, labels={"node": "node-a"})
    metrics.gauge("tethergate_nodes_online", 2)
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["tethergate_exec_total"]["value"] == 1
    assert snapshot["histograms"]["tethergate_exec_duration_seconds"]["count"] == 1
    assert snapshot["gauges"]["tethergate_nodes_online"]["value"] == 2
    text = metrics.render()
    assert 'tethergate_exec_total{node="node-a",outcome="ok"} 1' in text
    assert "tethergate_exec_duration_seconds_count" in text
    assert "tethergate_nodes_online 2" in text


def test_metrics_snapshot_keeps_every_label_set():
    metrics = Metrics()
    metrics.inc("tethergate_denials_total", labels={"reason": "freeze"})
    metrics.inc("tethergate_denials_total", labels={"reason": "tripwire"})
    counters = metrics.snapshot()["counters"]
    values = {entry["labels"]["reason"] for entry in counters.values()}
    assert values == {"freeze", "tripwire"}
