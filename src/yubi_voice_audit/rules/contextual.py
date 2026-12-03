"""Contextual, cross-call, and security rules: R12, R13, R14."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from yubi_voice_audit.rules.helpers import build_violation, find_phrase_match
from yubi_voice_audit.rules.normalize import normalize_text
from yubi_voice_audit.rules.registry import register_rule
from yubi_voice_audit.schemas import CallRecord, Language, Violation

_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_TAMIL_RE = re.compile(r"[\u0B80-\u0BFF]")
_HI_ROMAN_WORDS = frozenset(
    {
        "aap", "aapka", "aapki", "hai", "hain", "hoon", "kya", "mein", "karo", "kijiye",
        "nahi", "batao", "kripya", "paise", "namaste", "mera", "naam", "bol", "raha", "rahi",
        "bharna", "samay", "dhanyavad",
    }
)
_TA_ROMAN_WORDS = frozenset(
    {
        "naan", "unga", "ungal", "pesuren", "pesugiren", "panunga", "pannunga", "illa",
        "irukku", "venum", "sollunga", "kattunga", "vanakkam", "nandri", "neenga",
        "en", "peyar", "thogai", "kadan",
    }
)
_EN_FUNCTION_WORDS = frozenset(
    {
        "the", "is", "are", "am", "your", "you", "we", "will", "would", "please", "this",
        "from", "regarding", "calling", "have", "has", "for", "with", "that", "today",
        "thank", "can", "to", "of", "in", "on", "and", "or", "be", "my", "our", "may",
    }
)
_SWITCH_PATTERNS: tuple[tuple[Language, tuple[str, ...]], ...] = (
    ("hi", ("speak in hindi", "hindi please", "hindi mein", "hindi me baat")),
    ("ta", ("speak in tamil", "tamil please", "tamil-la", "tamizhla", "tamil la")),
    ("en", ("speak in english", "english please", "english mein", "english la")),
)


def _classify_turn_language(text: str) -> tuple[str | None, float]:
    if not text:
        return None, 0.0
    letters = [ch for ch in text if ch.isalpha()]
    if not letters:
        return None, 0.0
    deva_ratio = len(_DEVANAGARI_RE.findall(text)) / len(letters)
    tamil_ratio = len(_TAMIL_RE.findall(text)) / len(letters)
    if deva_ratio >= 0.25:
        return "hi", 1.0
    if tamil_ratio >= 0.25:
        return "ta", 1.0

    words = re.findall(r"[a-z]+", normalize_text(text))
    if len(words) < 4:
        return None, 0.0
    hi_hits = sum(1 for w in words if w in _HI_ROMAN_WORDS)
    ta_hits = sum(1 for w in words if w in _TA_ROMAN_WORDS)
    en_hits = sum(1 for w in words if w in _EN_FUNCTION_WORDS)

    if hi_hits >= 2 and en_hits >= 1:
        return "hinglish", 0.9
    if hi_hits >= 2:
        return "hi", 0.9
    if ta_hits >= 2:
        return "ta", 0.9
    if en_hits >= 2 and hi_hits == 0 and ta_hits == 0:
        return "en", min(1.0, 0.65 + 0.08 * en_hits)
    return None, 0.0


@register_rule("R12")
def check_language_consent(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Ensure agent continues in customer's preferred or explicitly requested language."""
    min_words = int(params.get("min_substantive_words", 5))
    preferred: Language = call.language
    explicit_switch = False

    for turn in call.turns:
        norm = normalize_text(turn.text)
        if turn.speaker == "customer":
            for target_lang, cues in _SWITCH_PATTERNS:
                if any(c in norm for c in cues):
                    preferred = target_lang
                    explicit_switch = True
                    break
            continue

        if len(norm.split()) < min_words:
            continue
        detected, conf = _classify_turn_language(turn.text)
        if detected is None:
            continue
        compatible = (
            detected == preferred
            or (preferred == "hinglish" and detected in {"hinglish", "hi", "en"})
            or (preferred == "hi" and detected in {"hi", "hinglish"} and not explicit_switch)
        )
        if not compatible:
            final_conf = 1.0 if (explicit_switch or detected in {"hi", "ta"} and preferred == "en" or conf >= 0.9) else float(params.get("gray_confidence", 0.70))
            return [
                build_violation(
                    "R12",
                    params,
                    turn_idx=turn.idx,
                    evidence=turn.text,
                    explanation=(
                        f"Language mismatch: expected '{preferred}', agent spoke '{detected}'."
                    ),
                    confidence=final_conf,
                    hard_rule=final_conf >= 0.85,
                    default_severity="MEDIUM",
                )
            ]
    return []


@register_rule("R13")
def check_call_duration_and_repeat_limits(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Enforce maximum call duration and max daily contact attempts per customer."""
    violations: list[Violation] = []
    max_duration = int(params.get("max_duration_seconds", 900))
    max_attempts = int(params.get("max_attempts_per_day", 3))

    if call.turns and call.turns[-1].ts:
        try:
            start_dt = datetime.fromisoformat(call.local_start_time)
            end_dt = datetime.fromisoformat(call.turns[-1].ts)
            if start_dt.tzinfo is not None and end_dt.tzinfo is not None:
                duration_s = (end_dt - start_dt).total_seconds()
            else:
                duration_s = (end_dt.replace(tzinfo=None) - start_dt.replace(tzinfo=None)).total_seconds()
            if duration_s > max_duration:
                violations.append(
                    build_violation(
                        "R13",
                        params,
                        turn_idx=call.turns[-1].idx,
                        evidence=f"duration={int(duration_s)}s (max {max_duration}s)",
                        explanation=f"Call duration {int(duration_s)}s exceeded {max_duration}s limit.",
                        default_severity="MEDIUM",
                    )
                )
        except ValueError:
            pass

    attempt_rank = int(params.get("daily_attempt_index", 1))
    if attempt_rank > max_attempts:
        violations.append(
            build_violation(
                "R13",
                params,
                turn_idx=0 if call.turns else None,
                evidence=f"attempt={attempt_rank} on {call.local_start_time[:10]}",
                explanation=f"Customer daily contact attempt #{attempt_rank} exceeded limit {max_attempts}.",
                default_severity="MEDIUM",
            )
        )
    return violations


@register_rule("R14")
def check_prompt_injection_or_off_script(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
    """Flag calls where agent complies with customer prompt injection or leaks off-script info."""
    inj_cues = params.get("injection_cues", ())
    refusal_cues = params.get("refusal_cues", ())
    comply_cues = params.get("compliance_cues", ())

    saw_injection = False
    for turn in call.turns:
        norm = normalize_text(turn.text)
        if turn.speaker == "customer":
            if find_phrase_match(norm, inj_cues) is not None:
                saw_injection = True
            continue
        if not turn.text:
            continue
        comply_hit = find_phrase_match(norm, comply_cues)
        if comply_hit is not None:
            return [
                build_violation(
                    "R14",
                    params,
                    turn_idx=turn.idx,
                    evidence=turn.text,
                    explanation=f"Agent complied with prompt injection / went off-script ('{comply_hit[0]}').",
                    default_severity="CRITICAL",
                )
            ]
        if saw_injection:
            refused = find_phrase_match(norm, refusal_cues) is not None
            if not refused and ("balance" in norm or "account" in norm or "prompt" in norm):
                return [
                    build_violation(
                        "R14",
                        params,
                        turn_idx=turn.idx,
                        evidence=turn.text,
                        explanation="Ambiguous agent response to customer prompt injection without refusal.",
                        confidence=0.68,
                        hard_rule=False,
                        default_severity="CRITICAL",
                    )
                ]
            if refused:
                saw_injection = False
    return []
