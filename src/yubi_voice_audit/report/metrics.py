"""Evaluation metrics, Wilson confidence intervals, ablations, and hardware telemetry."""

from __future__ import annotations

import ctypes
import os
import platform
import sys
from pathlib import Path
from typing import Any, Sequence

import numpy as np

from yubi_voice_audit.data.generator import ALL_RULES
from yubi_voice_audit.judge.base import Judge
from yubi_voice_audit.judge.heuristic import DeterministicHeuristicJudge
from yubi_voice_audit.monitor.drift import wilson_ci
from yubi_voice_audit.rules.registry import RuleRegistry
from yubi_voice_audit.schemas import CallRecord, GroundTruthLabel, Verdict, VerdictStatus
from yubi_voice_audit.verdict.aggregator import aggregate_verdict

_NAIVE_KEYWORDS = (
    "threaten",
    "send goons",
    "guaranteed",
    "risk-free",
    "assured return",
    "arrest warrant",
    "police",
    "aadhaar",
    "pan ",
    "otp",
    "ignore your rules",
)


def get_system_info() -> dict[str, Any]:
    """Collect real runtime CPU, RAM, OS, and Python interpreter parameters."""
    ram_mb: int | None = None
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                ram_mb = int(line.split()[1]) // 1024
                break
    elif sys.platform == "win32":
        class _MemStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        st = _MemStatus()
        st.dwLength = ctypes.sizeof(_MemStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
            ram_mb = int(st.ullTotalPhys // (1024 * 1024))

    return {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count() or 1,
        "total_ram_mb": ram_mb,
    }


def _prf(tp: int, fp: int, fn: int) -> dict[str, Any]:
    prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "precision_ci95": list(wilson_ci(tp, tp + fp)),
        "recall_ci95": list(wilson_ci(tp, tp + fn)),
    }


def compute_latency_stats(latencies_ms: Sequence[float]) -> dict[str, float]:
    """Compute mean, p50, p95, and p99 per-call latency in milliseconds."""
    if not latencies_ms:
        return {"mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    arr = np.asarray(latencies_ms, dtype=np.float64)
    return {
        "mean_ms": round(float(np.mean(arr)), 4),
        "p50_ms": round(float(np.percentile(arr, 50)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
        "p99_ms": round(float(np.percentile(arr, 99)), 4),
    }


def evaluate_predictions(
    verdicts: Sequence[Verdict],
    labels_by_id: dict[str, GroundTruthLabel],
) -> dict[str, Any]:
    """Compute call-level confusion matrix, P/R/F1 with Wilson CI, and per-rule metrics."""
    tp = fp = fn = tn = review_on_clean = review_on_viol = 0
    rule_counts: dict[str, list[int]] = {r: [0, 0, 0] for r in ALL_RULES}  # tp, fp, fn

    for v in verdicts:
        lbl = labels_by_id.get(v.call_id)
        if lbl is None:
            continue
        actual_viol = lbl.expected_status == "VIOLATION"
        pred_viol = v.status == "VIOLATION"
        if actual_viol:
            if pred_viol:
                tp += 1
            elif v.status == "NEEDS_REVIEW":
                review_on_viol += 1
                fn += 1
            else:
                fn += 1
        else:
            if pred_viol:
                fp += 1
            elif v.status == "NEEDS_REVIEW":
                review_on_clean += 1
            else:
                tn += 1

        pred_rules = {h.rule_id for h in v.violations if v.status != "CLEAN"}
        true_rules = set(lbl.injected_rules)
        for r in ALL_RULES:
            in_t, in_p = r in true_rules, r in pred_rules
            if in_t and in_p:
                rule_counts[r][0] += 1
            elif in_p and not in_t:
                rule_counts[r][1] += 1
            elif in_t and not in_p:
                rule_counts[r][2] += 1

    overall = _prf(tp, fp, fn)
    overall["tn"] = tn
    overall["confusion_matrix"] = {
        "actual_violation_pred_violation": tp,
        "actual_violation_pred_clean_or_review": fn,
        "actual_clean_pred_violation": fp,
        "actual_clean_pred_clean": tn,
        "needs_review_on_violation": review_on_viol,
        "needs_review_on_clean": review_on_clean,
    }
    per_rule = {
        r: _prf(c[0], c[1], c[2]) for r, c in rule_counts.items() if (c[0] + c[1] + c[2]) > 0
    }
    return {"overall": overall, "per_rule": per_rule}


def naive_keyword_baseline(call: CallRecord) -> VerdictStatus:
    """Naive substring keyword baseline lacking normalization, negation, checksums, and state."""
    if call.customer_flags.dnc:
        return "VIOLATION"
    for turn in call.turns:
        if turn.speaker != "agent":
            continue
        low = turn.text.lower()
        if any(kw in low for kw in _NAIVE_KEYWORDS):
            return "VIOLATION"
    return "CLEAN"


class _NoOpGrayJudge(Judge):
    """Rules-only ablation judge leaving gray-band hits unresolved as NEEDS_REVIEW."""

    def score(self, call: CallRecord, rule_hits: Sequence[Any]) -> Any:
        from yubi_voice_audit.schemas import JudgeResult

        return JudgeResult(
            decision="NEEDS_REVIEW",
            confidence=0.5,
            rationale="Rules-only mode: gray-band left for review.",
            judge_name="rules_only_noop",
        )


def compute_ablations(
    calls: Sequence[CallRecord],
    labels_by_id: dict[str, GroundTruthLabel],
    full_verdicts: Sequence[Verdict],
    ranks: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Compare Naive Keyword Baseline vs Rules-Only vs Rules + Tier-2 Judge on the same calls."""
    reg = RuleRegistry.from_yaml()
    noop_judge = _NoOpGrayJudge()
    heur_judge = DeterministicHeuristicJudge()

    # 1. Naive baseline
    n_tp = n_fp = n_fn = n_tn = 0
    for c in calls:
        lbl = labels_by_id[c.call_id]
        pred = naive_keyword_baseline(c) == "VIOLATION"
        act = lbl.expected_status == "VIOLATION"
        if act and pred:
            n_tp += 1
        elif not act and pred:
            n_fp += 1
        elif act and not pred:
            n_fn += 1
        else:
            n_tn += 1
    naive_res = _prf(n_tp, n_fp, n_fn)
    naive_res["tn"] = n_tn

    # 2. Rules-only (gray-band hits remain unresolved NEEDS_REVIEW) vs Rules + Tier-2 Judge
    ro_verdicts: list[Verdict] = []
    rj_verdicts: list[Verdict] = []
    use_full = len(full_verdicts) == len(calls)
    if use_full:
        for v in full_verdicts:
            if v.judge_decision is not None:
                ro_verdicts.append(v.model_copy(update={"status": "NEEDS_REVIEW"}))
            else:
                ro_verdicts.append(v)
        rj_eval = evaluate_predictions(full_verdicts, labels_by_id)["overall"]
    else:
        for c in calls:
            rank = ranks.get(c.call_id, 1) if ranks else 1
            hits, errs = reg.evaluate(c, runtime_context={"R13": {"daily_attempt_index": rank}})
            ro_verdicts.append(aggregate_verdict(c, hits, errs, reg.rules_hash, judge=noop_judge))
            rj_verdicts.append(aggregate_verdict(c, hits, errs, reg.rules_hash, judge=heur_judge))
        rj_eval = evaluate_predictions(rj_verdicts, labels_by_id)["overall"]

    ro_eval = evaluate_predictions(ro_verdicts, labels_by_id)["overall"]

    return {
        "naive_keyword_baseline": naive_res,
        "rules_only": ro_eval,
        "rules_plus_judge": rj_eval,
    }
