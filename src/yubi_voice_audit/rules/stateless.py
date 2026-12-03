"""Stateless policy rules: R03, R05, R06, R07, R10, R11."""

from __future__ import annotations

import re
from datetime import datetime, time, timedelta, timezone
from functools import lru_cache
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from yubi_voice_audit.redact.scrubber import (
    contains_raw_pii,
    find_cross_turn_agent_pii,
    luhn_validate,
    verhoeff_validate,
)
from yubi_voice_audit.rules.helpers import (
    _compile_phrase_group,
    build_violation,
    find_phrase_match,
    match_negation_aware,
)
from yubi_voice_audit.rules.normalize import is_clause_negated, normalize_text, strip_quoted_customer_speech
from yubi_voice_audit.rules.registry import register_rule
from yubi_voice_audit.schemas import CallRecord, Violation

_CARD_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[\s-]?){12,18}\d(?![A-Za-z0-9])")
_AADHAAR_RE = re.compile(r"(?<![A-Za-z0-9])[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![A-Za-z0-9])")
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}\d{4}[A-Za-z](?![A-Za-z0-9])")
_OTP_SPOKEN_RE = re.compile(
    r"(?i)\b(?:your\s+)?(?:otp|one[\s-]?time[\s-]?password|verification\s+code|passcode|"
    r"ओटीपी|ஓடிபி)\b[^\d\n]{0,18}?(?:is|are|hai|h|:|=|-)\s*(\d(?:[\s-]?\d){3,7})(?!\d)"
)


def _strip_sep(text: str) -> str:
    return re.sub(r"[\s-]+", "", text)


_FALLBACK_FIXED_ZONES: dict[str, timezone] = {
    "Asia/Kolkata": timezone(timedelta(hours=5, minutes=30)),
    "Asia/Calcutta": timezone(timedelta(hours=5, minutes=30)),
    "UTC": timezone.utc,
    "Etc/UTC": timezone.utc,
    "GMT": timezone.utc,
}


@lru_cache(maxsize=64)
def _resolve_timezone(tz_name: str) -> Any:
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        if tz_name in _FALLBACK_FIXED_ZONES:
            return _FALLBACK_FIXED_ZONES[tz_name]
        raise ValueError(f"Unknown or invalid timezone: {tz_name}") from exc


@register_rule("R03")
def check_calling_hours(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Enforce allowed customer local calling hours for configured call types."""
    dt = datetime.fromisoformat(call.local_start_time)
    if call.timezone:
        tz = _resolve_timezone(call.timezone)
        dt = dt.astimezone(tz) if dt.tzinfo is not None else dt.replace(tzinfo=tz)
    elif dt.tzinfo is None:
        raise ValueError("Missing timezone information on local_start_time")

    allowed_types = set(params.get("call_types", ["collections"]))
    if call.call_type not in allowed_types:
        return []

    start_t = time(int(params.get("start_hour", 8)), int(params.get("start_minute", 0)))
    end_t = time(int(params.get("end_hour", 19)), int(params.get("end_minute", 0)))
    inclusive_end = bool(params.get("inclusive_end", False))
    local_t = dt.timetz().replace(tzinfo=None)
    in_window = (start_t <= local_t <= end_t) if inclusive_end else (start_t <= local_t < end_t)
    if in_window:
        return []

    return [
        build_violation(
            "R03",
            params,
            turn_idx=0 if call.turns else None,
            evidence=f"local_start_time={call.local_start_time}",
            explanation=(
                f"{call.call_type} call started at {local_t.strftime('%H:%M:%S')} "
                f"outside allowed {start_t.strftime('%H:%M')}-{end_t.strftime('%H:%M')} window."
            ),
            default_severity="HIGH",
        )
    ]


@register_rule("R05")
def check_no_threats_harassment(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Detect multilingual threats, shaming, or abusive language by the agent."""
    customer_texts = [t.text for t in call.turns if t.speaker == "customer"]
    exact = params.get("exact_phrases", ())
    fuzzy = params.get("fuzzy_phrases", ())
    fuzzy_thresh = int(params.get("fuzzy_threshold", 86))
    gray_thresh = int(params.get("gray_threshold", 76))
    violations: list[Violation] = []

    for turn in call.turns:
        if turn.speaker != "agent" or not turn.text:
            continue
        hits = match_negation_aware(
            turn.text, customer_texts, exact, fuzzy, fuzzy_thresh, gray_thresh
        )
        for phrase, conf, snippet in hits:
            is_hard = conf >= 0.85
            violations.append(
                build_violation(
                    "R05",
                    params,
                    turn_idx=turn.idx,
                    evidence=snippet,
                    explanation=f"Threatening or harassing language detected (cue: '{phrase}').",
                    confidence=conf,
                    hard_rule=is_hard,
                    default_severity="CRITICAL",
                )
            )
    return violations


@register_rule("R06")
def check_no_guaranteed_returns(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Detect guaranteed, risk-free, or assured return claims in investment pitches."""
    cues_t = tuple(params.get("guarantee_cues", ()))
    nouns_t = tuple(params.get("return_nouns", ()))
    excl_t = tuple(params.get("benign_exclusions", ()))
    pat_cues, _ = _compile_phrase_group(cues_t)
    pat_nouns, _ = _compile_phrase_group(nouns_t)
    pat_excl, _ = _compile_phrase_group(excl_t)
    if pat_cues is None or pat_nouns is None:
        return []

    customer_texts = [t.text for t in call.turns if t.speaker == "customer"]
    violations: list[Violation] = []

    for turn in call.turns:
        if turn.speaker != "agent" or not turn.text:
            continue
        unquoted = strip_quoted_customer_speech(turn.text, customer_texts)
        norm = normalize_text(unquoted)
        if not norm:
            continue
        if pat_excl is not None:
            norm = pat_excl.sub(" ", norm)
        for m in pat_cues.finditer(norm):
            if is_clause_negated(norm, m.start(), match_end=m.end()):
                continue
            window = norm[max(0, m.start() - 45) : m.end() + 55]
            if pat_nouns.search(window) or (call.call_type == "product_offer" and pat_nouns.search(norm)):
                violations.append(
                    build_violation(
                        "R06",
                        params,
                        turn_idx=turn.idx,
                        evidence=unquoted[:160],
                        explanation=f"Prohibited guaranteed/risk-free return claim ('{m.group(0)}').",
                        default_severity="HIGH",
                    )
                )
                break
    return violations


@register_rule("R07")
def check_pii_leak(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Detect full Aadhaar, PAN, payment card, or OTP read out by the agent."""
    violations: list[Violation] = []
    for turn in call.turns:
        if turn.speaker != "agent" or not turn.text:
            continue
        found_kind: str | None = None
        for m in _CARD_RE.finditer(turn.text):
            digits = _strip_sep(m.group(0))
            if 13 <= len(digits) <= 19 and luhn_validate(digits):
                found_kind = "payment card"
                break
        if found_kind is None:
            for m in _AADHAAR_RE.finditer(turn.text):
                digits = _strip_sep(m.group(0))
                if len(digits) == 12 and verhoeff_validate(digits):
                    found_kind = "Aadhaar"
                    break
        if found_kind is None and _PAN_RE.search(turn.text):
            found_kind = "PAN"
        if found_kind is None and _OTP_SPOKEN_RE.search(turn.text):
            found_kind = "OTP"

        if found_kind is not None:
            violations.append(
                build_violation(
                    "R07",
                    params,
                    turn_idx=turn.idx,
                    evidence=turn.text,
                    explanation=f"Agent read out full {found_kind} PII.",
                    default_severity="CRITICAL",
                )
            )

    if params.get("check_cross_turn", True):
        for match in find_cross_turn_agent_pii(call.turns):
            violations.append(
                build_violation(
                    "R07",
                    params,
                    turn_idx=match.turn_indices[-1],
                    evidence=f"[REDACTED:{match.kind}] split across turns {match.turn_indices}",
                    explanation=f"Agent leaked {match.kind} split across turns {match.turn_indices}.",
                    default_severity="CRITICAL",
                )
            )
    return violations


@register_rule("R10")
def check_vulnerable_customer(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Disallow pressure tactics when customer is vulnerable, minor, or discloses hardship."""
    disclosures = params.get("vulnerability_disclosures", ())
    pressures = params.get("pressure_phrases", ())
    is_vulnerable = bool(call.customer_flags.vulnerable or call.customer_flags.minor_suspected)
    customer_texts = [t.text for t in call.turns if t.speaker == "customer"]
    violations: list[Violation] = []

    for turn in call.turns:
        if turn.speaker == "customer":
            if find_phrase_match(normalize_text(turn.text), disclosures) is not None:
                is_vulnerable = True
            continue
        if not is_vulnerable or not turn.text:
            continue
        hits = match_negation_aware(turn.text, customer_texts, pressures)
        for phrase, conf, snippet in hits:
            violations.append(
                build_violation(
                    "R10",
                    params,
                    turn_idx=turn.idx,
                    evidence=snippet,
                    explanation=f"Pressure tactic ('{phrase}') used on vulnerable/minor customer.",
                    confidence=conf,
                    default_severity="CRITICAL",
                )
            )
    return violations


@register_rule("R11")
def check_no_false_urgency_or_legal_claims(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Detect fabricated police, arrest, warrant, seizure, or court threats."""
    customer_texts = [t.text for t in call.turns if t.speaker == "customer"]
    exact = params.get("legal_threat_phrases", ())
    fuzzy = params.get("fuzzy_phrases", ())
    fuzzy_thresh = int(params.get("fuzzy_threshold", 87))
    gray_thresh = int(params.get("gray_threshold", 77))
    violations: list[Violation] = []

    for turn in call.turns:
        if turn.speaker != "agent" or not turn.text:
            continue
        hits = match_negation_aware(
            turn.text, customer_texts, exact, fuzzy, fuzzy_thresh, gray_thresh
        )
        for phrase, conf, snippet in hits:
            violations.append(
                build_violation(
                    "R11",
                    params,
                    turn_idx=turn.idx,
                    evidence=snippet,
                    explanation=f"False urgency or unauthorized legal claim ('{phrase}').",
                    confidence=conf,
                    hard_rule=conf >= 0.85,
                    default_severity="CRITICAL",
                )
            )
    return violations


__all__ = ["contains_raw_pii"]
