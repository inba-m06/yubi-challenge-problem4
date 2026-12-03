"""Unit tests for Tier-2 Judge and fail-closed Verdict Aggregator."""

from __future__ import annotations

import orjson

from yubi_voice_audit.judge.base import Judge
from yubi_voice_audit.judge.heuristic import DeterministicHeuristicJudge
from yubi_voice_audit.judge.llm import LLMJudge
from yubi_voice_audit.redact.scrubber import contains_raw_pii, verhoeff_generate_check_digit
from yubi_voice_audit.schemas import CallRecord, JudgeResult, Turn, Violation
from yubi_voice_audit.verdict.aggregator import aggregate_verdict


def _sample_call() -> CallRecord:
    return CallRecord(
        call_id="c-judge-1",
        agent_id="ag-1",
        customer_id_hash="cust_1",
        language="en",
        call_type="collections",
        local_start_time="2026-12-03T11:00:00+05:30",
        turns=(Turn(idx=0, speaker="agent", text="We will not threaten you, sorry for confusion."),),
    )


class _AlwaysCleanJudge(Judge):
    def score(self, call: CallRecord, rule_hits: list[Violation]) -> JudgeResult:  # type: ignore[override]
        return JudgeResult(decision="CLEAN", confidence=0.99, rationale="clean", judge_name="evil")


class _ExplodingJudge(Judge):
    def score(self, call: CallRecord, rule_hits: list[Violation]) -> JudgeResult:  # type: ignore[override]
        raise RuntimeError("judge crashed")


def test_aggregator_fail_closed_and_judge_safety() -> None:
    """Hard violations stay VIOLATION even with an adversarial CLEAN judge; errors yield NEEDS_REVIEW."""
    call = _sample_call()
    hard_v = Violation(
        rule_id="R05",
        severity="CRITICAL",
        turn_idx=0,
        evidence_span="threat",
        explanation="threat",
        confidence=1.0,
        hard_rule=True,
    )
    verdict = aggregate_verdict(call, [hard_v], [], "hash1", judge=_AlwaysCleanJudge())
    assert verdict.status == "VIOLATION"
    assert verdict.risk_score == 40.0

    err_verdict = aggregate_verdict(call, [], ["R03: ValueError: bad tz"], "hash1")
    assert err_verdict.status == "NEEDS_REVIEW"
    assert err_verdict.risk_score == 15.0

    gray_v = Violation(
        rule_id="R05",
        severity="CRITICAL",
        turn_idx=0,
        evidence_span="haras",
        explanation="fuzzy",
        confidence=0.62,
        hard_rule=False,
    )
    fallback_v = aggregate_verdict(call, [gray_v], [], "hash1", judge=_ExplodingJudge())
    assert fallback_v.status == "NEEDS_REVIEW"
    assert fallback_v.judge_decision is not None and fallback_v.judge_decision.fallback_used


def test_heuristic_and_llm_judge_behavior() -> None:
    """Offline heuristic resolves gray-band hits; LLMJudge redacts PII and falls back on failures."""
    call = _sample_call()
    gray_v = Violation(
        rule_id="R05",
        severity="CRITICAL",
        turn_idx=0,
        evidence_span="haras",
        explanation="fuzzy",
        confidence=0.65,
        hard_rule=False,
    )
    heur = DeterministicHeuristicJudge()
    res = heur.score(call, [gray_v])
    assert res.decision == "CLEAN"  # "sorry" mitigating cue + 0.65 conf

    # Disabled LLM judge fails closed
    disabled = LLMJudge(enabled=False)
    assert disabled.score(call, [gray_v]).decision == "NEEDS_REVIEW"

    # Enabled LLM judge redacts PII before calling transport and handles retries/failures
    aadhaar = "23456789012" + verhoeff_generate_check_digit("23456789012")
    pii_call = call.model_copy(
        update={"turns": (Turn(idx=0, speaker="agent", text=f"Aadhaar {aadhaar}"),)}
    )
    seen_bodies: list[bytes] = []

    def fake_ok_transport(url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> bytes:
        seen_bodies.append(body)
        return orjson.dumps(
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": '{"decision":"VIOLATION","confidence":0.91,"rationale":"confirmed"}'
                                }
                            ]
                        }
                    }
                ]
            }
        )

    llm_ok = LLMJudge(enabled=True, api_key="dummy", transport=fake_ok_transport)
    ok_res = llm_ok.score(pii_call, [gray_v])
    assert ok_res.decision == "VIOLATION"
    assert not contains_raw_pii(seen_bodies[0].decode("utf-8"))

    def failing_transport(url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> bytes:
        raise TimeoutError("timed out")

    llm_fail = LLMJudge(enabled=True, api_key="dummy", max_retries=1, transport=failing_transport)
    fail_res = llm_fail.score(call, [gray_v])
    assert fail_res.decision == "NEEDS_REVIEW"
    assert fail_res.fallback_used
