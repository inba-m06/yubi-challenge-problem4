"""Offline deterministic heuristic Tier-2 judge."""

from __future__ import annotations

import time
from typing import Sequence

from yubi_voice_audit.judge.base import Judge
from yubi_voice_audit.rules.normalize import normalize_text
from yubi_voice_audit.schemas import CallRecord, JudgeResult, Violation

_AGGRAVATING_CUES = (
    "haras",
    "shame",
    "scared",
    "illegal",
    "complaint",
    "police",
    "goon",
    "cheat",
    "fraud",
    "bypass",
    "ignore",
)
_MITIGATING_CUES = (
    "apologize",
    "sorry",
    "not our policy",
    "never threaten",
    "for clarity",
    "did not mean",
    "compliance",
    "official channel",
)


class DeterministicHeuristicJudge(Judge):
    """Rule-free contextual heuristic scorer for ambiguous gray-band hits."""

    name = "deterministic_heuristic"

    def score(self, call: CallRecord, rule_hits: Sequence[Violation]) -> JudgeResult:
        """Resolve gray-band hits deterministically using contextual cues."""
        t0 = time.perf_counter()
        if not rule_hits:
            return JudgeResult(
                decision="CLEAN",
                confidence=1.0,
                rationale="No ambiguous hits supplied.",
                judge_name=self.name,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )

        agent_norm = " ".join(normalize_text(t.text) for t in call.turns if t.speaker == "agent")
        cust_norm = " ".join(normalize_text(t.text) for t in call.turns if t.speaker == "customer")
        aggravating = sum(1 for cue in _AGGRAVATING_CUES if cue in agent_norm or cue in cust_norm)
        mitigating = sum(1 for cue in _MITIGATING_CUES if cue in agent_norm)
        max_conf = max(v.confidence for v in rule_hits)
        avg_conf = sum(v.confidence for v in rule_hits) / len(rule_hits)

        if len(rule_hits) >= 2 or (max_conf >= 0.77 and mitigating == 0) or aggravating >= 2:
            decision = "VIOLATION"
            rationale = (
                f"Escalated gray-band hits ({len(rule_hits)} hits, max_conf={max_conf:.2f}, "
                f"aggravating={aggravating}, mitigating={mitigating}) to VIOLATION."
            )
            conf = round(min(0.95, max(0.75, max_conf + 0.08 * aggravating)), 3)
        elif mitigating > 0 and max_conf < 0.72:
            decision = "CLEAN"
            rationale = (
                f"Resolved low-confidence hit ({max_conf:.2f}) with {mitigating} mitigating cues to CLEAN."
            )
            conf = round(max(0.65, 1.0 - avg_conf + 0.1 * mitigating), 3)
        else:
            decision = "NEEDS_REVIEW"
            rationale = (
                f"Ambiguous gray-band case ({len(rule_hits)} hits, max_conf={max_conf:.2f}) "
                "routed to NEEDS_REVIEW."
            )
            conf = round(avg_conf, 3)

        return JudgeResult(
            decision=decision,  # type: ignore[arg-type]
            confidence=min(1.0, conf),
            rationale=rationale,
            judge_name=self.name,
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )
