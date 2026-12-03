"""Unit tests for drift monitoring, CUSUM/z-score alerts, and review queue sampling."""

from __future__ import annotations

from pathlib import Path

from yubi_voice_audit.data.generator import generate_dataset
from yubi_voice_audit.monitor.drift import analyze_drift, estimate_false_negative_rate, sample_review_queue
from yubi_voice_audit.redact.scrubber import contains_raw_pii
from yubi_voice_audit.rules.registry import RuleRegistry
from yubi_voice_audit.verdict.aggregator import aggregate_verdict


def test_drift_alert_and_review_queue_sampling(tmp_path: Path) -> None:
    """Drift detector fires on agent_version spike and review queue samples CLEAN calls safely."""
    calls, labels = generate_dataset(
        600, seed=42, split="dev", violation_rate=0.15, drift_agent_version="v2.1"
    )
    reg = RuleRegistry.from_yaml()
    calls_by_id = {c.call_id: c for c in calls}
    labels_by_id = {l.call_id: l for l in labels}
    verdicts = []
    for c in calls:
        hits, errs = reg.evaluate(c)
        verdicts.append(aggregate_verdict(c, hits, errs, reg.rules_hash))

    drift = analyze_drift(verdicts, calls_by_id, baseline_version="v1.0", window_size=50, z_threshold=2.0)
    assert any(a["agent_version"] == "v2.1" for a in drift["alerts"])

    rq_path = tmp_path / "review_queue.jsonl"
    sampled = sample_review_queue(verdicts, calls_by_id, out_path=rq_path, sample_rate=0.1, min_samples=15)
    assert len(sampled) >= 15
    assert not contains_raw_pii(rq_path.read_text(encoding="utf-8"))
    fnr = estimate_false_negative_rate(sampled, labels_by_id)
    assert 0.0 <= fnr["estimated_fnr"] <= 1.0
    assert fnr["wilson_95_ci"][0] <= fnr["wilson_95_ci"][1]
