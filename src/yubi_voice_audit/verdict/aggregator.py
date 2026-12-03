"""Fail-closed verdict aggregation, severity risk scoring, and judge safety guards."""

from __future__ import annotations

from typing import Sequence

from yubi_voice_audit import __version__
from yubi_voice_audit.judge.base import Judge
from yubi_voice_audit.judge.heuristic import DeterministicHeuristicJudge
from yubi_voice_audit.redact.scrubber import redact_call, redact_text
from yubi_voice_audit.schemas import CallRecord, JudgeResult, Severity, Verdict, VerdictStatus, Violation

SEVERITY_WEIGHTS: dict[Severity, float] = {
    "CRITICAL": 40.0,
    "HIGH": 25.0,
    "MEDIUM": 12.0,
    "LOW": 5.0,
}


def compute_risk_score(
    violations: Sequence[Violation],
    rule_errors: Sequence[str] = (),
) -> float:
    """Compute bounded [0, 100] risk score from severity weights and rule errors."""
    raw = sum(SEVERITY_WEIGHTS[v.severity] * v.confidence for v in violations)
    raw += 15.0 * len(rule_errors)
    return round(min(100.0, raw), 2)


def aggregate_verdict(
    call: CallRecord,
    violations: Sequence[Violation],
    rule_errors: Sequence[str],
    rules_hash: str,
    *,
    judge: Judge | None = None,
    gray_low: float = 0.45,
    gray_high: float = 0.85,
    engine_version: str = __version__,
) -> Verdict:
    """Aggregate rule outputs and Tier-2 judge decisions under strict fail-closed invariants."""
    safe_violations = tuple(
        sorted(
            (
                v.model_copy(
                    update={
                        "evidence_span": redact_text(v.evidence_span)[:180],
                        "explanation": redact_text(v.explanation),
                    }
                )
                for v in violations
            ),
            key=lambda v: (v.rule_id, v.turn_idx if v.turn_idx is not None else -1, v.explanation),
        )
    )
    safe_errors = tuple(redact_text(e) for e in rule_errors)
    hard_hits = [v for v in safe_violations if v.hard_rule and v.confidence >= gray_high]
    gray_hits = [v for v in safe_violations if not v.hard_rule or gray_low <= v.confidence < gray_high]

    judge_decision: JudgeResult | None = None
    status: VerdictStatus

    if hard_hits:
        # Invariant I9: hard-rule violations are always VIOLATION and never downgraded.
        status = "VIOLATION"
    elif safe_errors:
        # Invariant I1: any rule/engine exception never yields CLEAN.
        status = "NEEDS_REVIEW"
    elif gray_hits:
        active_judge = judge if judge is not None else DeterministicHeuristicJudge()
        safe_call = redact_call(call)
        try:
            res = active_judge.score(safe_call, gray_hits)
            judge_decision = res.model_copy(update={"rationale": redact_text(res.rationale)})
            status = judge_decision.decision
        except Exception as exc:  # noqa: BLE001 — fail closed on judge exception
            judge_decision = JudgeResult(
                decision="NEEDS_REVIEW",
                confidence=0.0,
                rationale=redact_text(f"Judge exception ({type(exc).__name__}); fail-closed."),
                judge_name=getattr(active_judge, "name", "unknown_judge"),
                fallback_used=True,
            )
            status = "NEEDS_REVIEW"
    else:
        status = "CLEAN"

    # Hard final invariant guards
    if hard_hits and status != "VIOLATION":
        status = "VIOLATION"
    if safe_errors and status == "CLEAN":
        status = "NEEDS_REVIEW"

    return Verdict(
        call_id=call.call_id,
        status=status,
        violations=safe_violations,
        risk_score=compute_risk_score(safe_violations, safe_errors),
        engine_version=engine_version,
        rules_hash=rules_hash,
        judge_decision=judge_decision,
        rule_errors=safe_errors,
    )
