"""Shared multilingual matching and violation construction utilities."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Iterable

from yubi_voice_audit.redact.scrubber import redact_text
from yubi_voice_audit.rules.normalize import (
    fuzzy_contains_phrase,
    is_clause_negated,
    normalize_text,
    strip_quoted_customer_speech,
    translit_fold,
)
from yubi_voice_audit.schemas import Severity, Violation


@lru_cache(maxsize=512)
def _compile_phrase_pattern(norm_phrase: str) -> re.Pattern[str]:
    escaped = re.escape(norm_phrase)
    if norm_phrase and norm_phrase[0].isalnum():
        escaped = r"(?<!\w)" + escaped
    if norm_phrase and norm_phrase[-1].isalnum():
        escaped = escaped + r"(?!\w)"
    return re.compile(escaped)


def find_phrase_match(norm_text: str, phrases: Iterable[str]) -> tuple[str, int] | None:
    """Return (matched_phrase, start_index) using cached word-boundary regexes."""
    folded_text: str | None = None
    for raw_phrase in phrases:
        p_norm = normalize_text(raw_phrase)
        if not p_norm:
            continue
        m = _compile_phrase_pattern(p_norm).search(norm_text)
        if m:
            return raw_phrase, m.start()
        if p_norm.isascii():
            if folded_text is None:
                folded_text = translit_fold(norm_text)
            p_fold = translit_fold(p_norm)
            if p_fold != p_norm:
                mf = _compile_phrase_pattern(p_fold).search(folded_text)
                if mf:
                    return raw_phrase, mf.start()
    return None


def match_negation_aware(
    agent_text: str,
    customer_texts: Iterable[str],
    exact_phrases: Iterable[str],
    fuzzy_phrases: Iterable[str] = (),
    fuzzy_threshold: int = 86,
    gray_threshold: int = 76,
) -> list[tuple[str, float, str]]:
    """Detect exact and fuzzy phrases while filtering customer quotes and negations."""
    unquoted = strip_quoted_customer_speech(agent_text, customer_texts)
    norm = normalize_text(unquoted)
    if not norm:
        return []

    hits: list[tuple[str, float, str]] = []
    for raw_phrase in exact_phrases:
        p_norm = normalize_text(raw_phrase)
        if not p_norm:
            continue
        pat = _compile_phrase_pattern(p_norm)
        for m in pat.finditer(norm):
            if not is_clause_negated(norm, m.start()):
                snippet = unquoted[max(0, m.start() - 20) : m.end() + 40].strip() or unquoted[:120]
                hits.append((raw_phrase, 1.0, snippet))
                break
        if hits:
            return hits

    if fuzzy_phrases:
        best = fuzzy_contains_phrase(norm, fuzzy_phrases, threshold=gray_threshold)
        if best is not None:
            phrase, score = best
            anchor = norm.find(normalize_text(phrase).split()[0])
            if anchor >= 0 and is_clause_negated(norm, anchor):
                return []
            conf = 1.0 if score >= fuzzy_threshold else round(max(0.50, score / 100.0), 3)
            hits.append((phrase, conf, unquoted[:140]))
    return hits


def build_violation(
    rule_id: str,
    params: dict[str, Any],
    turn_idx: int | None,
    evidence: str,
    explanation: str,
    confidence: float = 1.0,
    hard_rule: bool | None = None,
    default_severity: Severity = "HIGH",
) -> Violation:
    """Create an immutable Violation with redacted evidence span."""
    severity: Severity = params.get("_severity", default_severity)
    is_hard = bool(params.get("_hard_rule", True)) if hard_rule is None else hard_rule
    return Violation(
        rule_id=rule_id,
        severity=severity,
        turn_idx=turn_idx,
        evidence_span=redact_text(evidence)[:180],
        explanation=redact_text(explanation),
        confidence=confidence,
        hard_rule=is_hard,
    )
