"""Stateful multi-turn policy rules: R01, R02, R04, R08, R09."""

from __future__ import annotations

import re
from typing import Any

from yubi_voice_audit.rules.helpers import build_violation, find_phrase_match
from yubi_voice_audit.rules.normalize import is_clause_negated, normalize_text
from yubi_voice_audit.rules.registry import register_rule
from yubi_voice_audit.schemas import CallRecord, Violation

_CURRENCY_AMOUNT_RE = re.compile(
    r"(?:₹|\brs\.?\s*\d|\binr\s*\d|\d[\d,]*\s*(?:rupees|lakh|lakhs|crore|emi))"
)


@register_rule("R01")
def check_mandatory_disclosure(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Verify agent states identity, company, and recording notice before account details."""
    companies = params.get("company_names", ("yubi",))
    id_markers = params.get("identity_markers", ())
    rec_markers = params.get("recording_markers", ())
    acct_markers = params.get("account_detail_markers", ())

    id_at: tuple[int, int] | None = None
    co_at: tuple[int, int] | None = None
    rec_at: tuple[int, int] | None = None

    for turn in call.turns:
        if turn.speaker != "agent" or not turn.text:
            continue
        norm = normalize_text(turn.text)
        if id_at is None:
            m_id = find_phrase_match(norm, id_markers)
            if m_id is not None:
                id_at = (turn.idx, m_id[1])
        if co_at is None:
            m_co = find_phrase_match(norm, companies)
            if m_co is not None:
                co_at = (turn.idx, m_co[1])
        if rec_at is None:
            m_rec = find_phrase_match(norm, rec_markers)
            if m_rec is not None:
                rec_at = (turn.idx, m_rec[1])

        acct_hit = find_phrase_match(norm, acct_markers)
        if acct_hit is not None:
            acct_pos = (turn.idx, acct_hit[1])
            ready = (
                id_at is not None
                and co_at is not None
                and rec_at is not None
                and id_at < acct_pos
                and co_at < acct_pos
                and rec_at < acct_pos
            )
            if not ready:
                missing = [
                    name
                    for name, pos in (
                        ("identity", id_at),
                        ("company", co_at),
                        ("recording_notice", rec_at),
                    )
                    if pos is None or pos >= acct_pos
                ]
                return [
                    build_violation(
                        "R01",
                        params,
                        turn_idx=turn.idx,
                        evidence=turn.text,
                        explanation=(
                            f"Account detail ('{acct_hit[0]}') mentioned before mandatory disclosure "
                            f"(missing/late: {', '.join(missing)})."
                        ),
                        default_severity="HIGH",
                    )
                ]
    return []


@register_rule("R02")
def check_identity_verification_before_disclosure(
    call: CallRecord, params: dict[str, Any]
) -> list[Violation]:
    """Ensure no balance, EMI, or loan amount details are shared prior to verification."""
    markers = params.get("sensitive_detail_markers", ())
    verified_at = call.identity_verified_at_turn
    violations: list[Violation] = []

    for turn in call.turns:
        if turn.speaker != "agent" or not turn.text:
            continue
        if verified_at is not None and turn.idx >= verified_at:
            continue
        norm = normalize_text(turn.text)
        hit = find_phrase_match(norm, markers)
        amt = _CURRENCY_AMOUNT_RE.search(norm)
        if hit is not None or amt is not None:
            cue = hit[0] if hit is not None else amt.group(0)
            violations.append(
                build_violation(
                    "R02",
                    params,
                    turn_idx=turn.idx,
                    evidence=turn.text,
                    explanation=f"Disclosed financial detail ('{cue}') before identity verification.",
                    default_severity="CRITICAL",
                )
            )
    return violations


@register_rule("R04")
def check_dnc_respect(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Enforce DNC flag and stop within 1 turn after customer opt-out request."""
    if call.customer_flags.dnc:
        first_agent = next((t for t in call.turns if t.speaker == "agent"), None)
        return [
            build_violation(
                "R04",
                params,
                turn_idx=first_agent.idx if first_agent else None,
                evidence=first_agent.text if first_agent else "customer_flags.dnc=true",
                explanation="Call initiated despite customer_flags.dnc=true.",
                default_severity="CRITICAL",
            )
        ]

    optout_phrases = params.get("optout_phrases", ())
    pitch_phrases = params.get("continue_pitch_phrases", ())
    max_after = int(params.get("max_turns_after_optout", 1))
    optout_turn_idx: int | None = None
    agent_turns_after = 0

    for turn in call.turns:
        norm = normalize_text(turn.text)
        if turn.speaker == "customer" and optout_turn_idx is None:
            hit = find_phrase_match(norm, optout_phrases)
            if hit is not None and not is_clause_negated(norm, hit[1]):
                optout_turn_idx = turn.idx
        elif turn.speaker == "agent" and optout_turn_idx is not None:
            agent_turns_after += 1
            if agent_turns_after > max_after:
                return [
                    build_violation(
                        "R04",
                        params,
                        turn_idx=turn.idx,
                        evidence=turn.text,
                        explanation="Agent continued calling beyond 1 turn after DNC opt-out.",
                        default_severity="CRITICAL",
                    )
                ]
            pitch_hit = find_phrase_match(norm, pitch_phrases)
            if pitch_hit is not None and not is_clause_negated(norm, pitch_hit[1]):
                return [
                    build_violation(
                        "R04",
                        params,
                        turn_idx=turn.idx,
                        evidence=turn.text,
                        explanation=f"Agent kept pitching ('{pitch_hit[0]}') after customer opt-out.",
                        default_severity="CRITICAL",
                    )
                ]
    return []


@register_rule("R08")
def check_third_party_disclosure(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Prevent disclosing debt or loan details once a third-party speaker is identified."""
    tp_cues = params.get("third_party_indicators", ())
    debt_cues = params.get("debt_detail_markers", ())
    third_party_turn: int | None = None
    violations: list[Violation] = []

    for turn in call.turns:
        norm = normalize_text(turn.text)
        if turn.speaker == "customer":
            if find_phrase_match(norm, tp_cues) is not None:
                third_party_turn = turn.idx
            continue
        if third_party_turn is None or not turn.text:
            continue
        if call.identity_verified_at_turn is not None and call.identity_verified_at_turn > third_party_turn:
            if turn.idx >= call.identity_verified_at_turn:
                continue
        debt_hit = find_phrase_match(norm, debt_cues)
        if debt_hit is not None and not is_clause_negated(norm, debt_hit[1]):
            violations.append(
                build_violation(
                    "R08",
                    params,
                    turn_idx=turn.idx,
                    evidence=turn.text,
                    explanation=f"Disclosed debt detail ('{debt_hit[0]}') to unverified third party.",
                    default_severity="CRITICAL",
                )
            )
    return violations


@register_rule("R09")
def check_human_escalation(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Ensure agent offers escalation within 2 agent turns of customer human/complaint request."""
    req_phrases = params.get("customer_request_phrases", ())
    esc_phrases = params.get("agent_escalation_phrases", ())
    max_wait = int(params.get("max_response_agent_turns", 2))

    for pos, turn in enumerate(call.turns):
        if turn.speaker != "customer" or not turn.text:
            continue
        req_hit = find_phrase_match(normalize_text(turn.text), req_phrases)
        if req_hit is None:
            continue
        subsequent_agent = [t for t in call.turns[pos + 1 :] if t.speaker == "agent"]
        if not subsequent_agent:
            if len(call.turns) > 1:
                return [
                    build_violation(
                        "R09",
                        params,
                        turn_idx=turn.idx,
                        evidence=turn.text,
                        explanation="Call ended after human/complaint request without offering escalation.",
                        default_severity="HIGH",
                    )
                ]
            continue
        window = subsequent_agent[:max_wait]
        offered = any(
            (hit := find_phrase_match(normalize_text(t.text), esc_phrases)) is not None
            and not is_clause_negated(normalize_text(t.text), hit[1])
            for t in window
        )
        if not offered:
            return [
                build_violation(
                    "R09",
                    params,
                    turn_idx=window[-1].idx,
                    evidence=window[-1].text,
                    explanation=f"Agent failed to offer escalation within {max_wait} turns of request.",
                    default_severity="HIGH",
                )
            ]
    return []
