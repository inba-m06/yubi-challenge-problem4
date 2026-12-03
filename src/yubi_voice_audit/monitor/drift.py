"""Continuous audit monitoring: sliding-window rates, drift detection, and review sampling."""

from __future__ import annotations

import math
import random
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import orjson

from yubi_voice_audit.redact.scrubber import redact_call
from yubi_voice_audit.schemas import CallRecord, GroundTruthLabel, Verdict


@dataclass(frozen=True)
class DriftAlert:
    """Alert emitted when a newer agent_version spikes violations over baseline."""

    agent_version: str
    rule_id: str
    baseline_rate: float
    current_rate: float
    z_score: float
    cusum_score: float
    severity: str


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)


def two_proportion_z(k1: int, n1: int, k2: int, n2: int) -> float:
    """Compute one-sided two-proportion z-score comparing (k2/n2) against baseline (k1/n1)."""
    if n1 <= 0 or n2 <= 0:
        return 0.0
    p1 = k1 / n1
    p2 = k2 / n2
    pooled = (k1 + k2) / (n1 + n2)
    se = math.sqrt(max(1e-12, pooled * (1.0 - pooled) * (1.0 / n1 + 1.0 / n2)))
    return round((p2 - p1) / se, 3)


def compute_cusum(events: Sequence[int], baseline_rate: float, slack: float = 0.05) -> float:
    """Compute maximum one-sided CUSUM statistic over binary violation indicators."""
    s = 0.0
    max_s = 0.0
    ref = baseline_rate + slack
    for x in events:
        s = max(0.0, s + (x - ref))
        if s > max_s:
            max_s = s
    return round(max_s, 3)


def analyze_drift(
    verdicts: Sequence[Verdict],
    calls_by_id: dict[str, CallRecord],
    *,
    baseline_version: str = "v1.0",
    window_size: int = 200,
    z_threshold: float = 2.5,
    cusum_threshold: float = 4.5,
) -> dict[str, Any]:
    """Compute sliding-window rule rates and drift alerts across agent versions."""
    verdicts_by_ver: dict[str, list[Verdict]] = defaultdict(list)
    for v in verdicts:
        call = calls_by_id.get(v.call_id)
        ver = call.agent_version if call else "unknown"
        verdicts_by_ver[ver].append(v)

    if baseline_version not in verdicts_by_ver and verdicts_by_ver:
        baseline_version = sorted(verdicts_by_ver)[0]

    base_verdicts = verdicts_by_ver.get(baseline_version, [])
    base_n = len(base_verdicts)
    base_any = sum(1 for v in base_verdicts if v.status != "CLEAN")
    base_rule_counts: dict[str, int] = defaultdict(int)
    for v in base_verdicts:
        for hit_rule in {h.rule_id for h in v.violations}:
            base_rule_counts[hit_rule] += 1

    alerts: list[DriftAlert] = []
    version_stats: dict[str, dict[str, Any]] = {}

    for ver, items in sorted(verdicts_by_ver.items()):
        n = len(items)
        ordered = sorted(items, key=lambda v: v.call_id)
        window: deque[int] = deque(maxlen=window_size)
        max_win_rate = 0.0
        any_events: list[int] = []
        rule_events: dict[str, list[int]] = defaultdict(list)

        for v in ordered:
            flagged = 1 if v.status != "CLEAN" else 0
            any_events.append(flagged)
            window.append(flagged)
            if len(window) >= min(20, n):
                max_win_rate = max(max_win_rate, sum(window) / len(window))
            hit_rules = {h.rule_id for h in v.violations}
            for r_idx in range(1, 15):
                rid = f"R{r_idx:02d}"
                rule_events[rid].append(1 if rid in hit_rules else 0)

        cur_any = sum(any_events)
        cur_rate = cur_any / max(1, n)
        version_stats[ver] = {
            "count": n,
            "violation_rate": round(cur_rate, 4),
            "max_sliding_window_rate": round(max_win_rate, 4),
        }

        if ver == baseline_version or base_n == 0:
            continue

        base_rate = base_any / base_n
        z_overall = two_proportion_z(base_any, base_n, cur_any, n)
        cusum_overall = compute_cusum(any_events, base_rate)
        if z_overall >= z_threshold or cusum_overall >= cusum_threshold:
            alerts.append(
                DriftAlert(
                    agent_version=ver,
                    rule_id="OVERALL",
                    baseline_rate=round(base_rate, 4),
                    current_rate=round(cur_rate, 4),
                    z_score=z_overall,
                    cusum_score=cusum_overall,
                    severity="CRITICAL" if z_overall >= 4.0 else "WARNING",
                )
            )
        for rid, ev in sorted(rule_events.items()):
            cur_rk = sum(ev)
            if cur_rk == 0:
                continue
            b_rk = base_rule_counts[rid]
            b_rate = b_rk / base_n
            z_r = two_proportion_z(b_rk, base_n, cur_rk, n)
            c_r = compute_cusum(ev, b_rate)
            if z_r >= z_threshold or c_r >= cusum_threshold:
                alerts.append(
                    DriftAlert(
                        agent_version=ver,
                        rule_id=rid,
                        baseline_rate=round(b_rate, 4),
                        current_rate=round(cur_rk / n, 4),
                        z_score=z_r,
                        cusum_score=c_r,
                        severity="WARNING",
                    )
                )

    return {
        "baseline_version": baseline_version,
        "window_size": window_size,
        "versions": version_stats,
        "alerts": [a.__dict__ for a in alerts],
    }


def sample_review_queue(
    verdicts: Sequence[Verdict],
    calls_by_id: dict[str, CallRecord],
    *,
    out_path: Path | None = None,
    sample_rate: float = 0.05,
    min_samples: int = 20,
    seed: int = 42,
) -> list[dict[str, Any]]:
    """Create stratified deterministic sample of CLEAN calls for human audit."""
    clean_verdicts = [v for v in verdicts if v.status == "CLEAN"]
    if not clean_verdicts:
        return []
    strata: dict[tuple[str, str, str], list[Verdict]] = defaultdict(list)
    for v in clean_verdicts:
        c = calls_by_id.get(v.call_id)
        key = (c.call_type, c.language, c.agent_version) if c else ("unknown", "unknown", "unknown")
        strata[key].append(v)

    rng = random.Random(seed)
    target_total = min(len(clean_verdicts), max(min_samples, int(math.ceil(len(clean_verdicts) * sample_rate))))
    sampled: list[Verdict] = []
    for key in sorted(strata):
        bucket = sorted(strata[key], key=lambda x: x.call_id)
        k = max(1, int(round(target_total * len(bucket) / len(clean_verdicts))))
        sampled.extend(rng.sample(bucket, min(len(bucket), k)))
    sampled = sorted(sampled[:target_total], key=lambda x: x.call_id)

    queue_entries: list[dict[str, Any]] = []
    for v in sampled:
        c = calls_by_id.get(v.call_id)
        safe_call = redact_call(c).model_dump() if c else None
        queue_entries.append({"call_id": v.call_id, "verdict": v.model_dump(), "call": safe_call})

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("wb") as fh:
            for item in queue_entries:
                fh.write(orjson.dumps(item) + b"\n")
    return queue_entries


def estimate_false_negative_rate(
    review_entries: Sequence[dict[str, Any]],
    labels_by_id: dict[str, GroundTruthLabel],
) -> dict[str, Any]:
    """Estimate false-negative rate and Wilson 95% CI from the stratified CLEAN review sample."""
    n = len(review_entries)
    fn = 0
    for item in review_entries:
        lbl = labels_by_id.get(str(item["call_id"]))
        if lbl is not None and lbl.expected_status == "VIOLATION":
            fn += 1
    ci_low, ci_high = wilson_ci(fn, n)
    return {
        "reviewed_clean_sample": n,
        "false_negatives": fn,
        "estimated_fnr": round(fn / n, 5) if n > 0 else 0.0,
        "wilson_95_ci": [ci_low, ci_high],
    }
