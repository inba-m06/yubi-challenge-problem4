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


@lru_cache(maxsize=256)
def _compile_phrase_group(phrases: tuple[str, ...]) -> tuple[re.Pattern[str] | None, re.Pattern[str] | None]:
    norm_parts: list[str] = []
    fold_parts: list[str] = []
    seen_norm: set[str] = set()
    seen_fold: set[str] = set()
    for raw_phrase in phrases:
        p_norm = normalize_text(raw_phrase)
        if not p_norm or p_norm in seen_norm:
            continue
        seen_norm.add(p_norm)
        esc = re.escape(p_norm)
        if p_norm[0].isalnum():
            esc = r"(?<!\w)" + esc
        if p_norm[-1].isalnum():
            esc = esc + r"(?!\w)"
        norm_parts.append(esc)
        if p_norm.isascii():
            p_fold = translit_fold(p_norm)
            if p_fold != p_norm and p_fold not in seen_fold:
                seen_fold.add(p_fold)
                fesc = re.escape(p_fold)
                if p_fold[0].isalnum():
                    fesc = r"(?<!\w)" + fesc
                if p_fold[-1].isalnum():
                    fesc = fesc + r"(?!\w)"
                fold_parts.append(fesc)
    norm_parts.sort(key=len, reverse=True)
    fold_parts.sort(key=len, reverse=True)
    pat_norm = re.compile("|".join(norm_parts)) if norm_parts else None
    pat_fold = re.compile("|".join(fold_parts)) if fold_parts else None
    return pat_norm, pat_fold


def find_phrase_match(norm_text: str, phrases: Iterable[str]) -> tuple[str, int] | None:
    """Return (matched_phrase, start_index) using a cached alternation regex."""
    phrase_tuple = phrases if isinstance(phrases, tuple) else tuple(phrases)
    if not phrase_tuple or not norm_text:
        return None
    pat_norm, pat_fold = _compile_phrase_group(phrase_tuple)
    if pat_norm is not None:
        m = pat_norm.search(norm_text)
        if m:
            return m.group(0), m.start()
    if pat_fold is not None and norm_text.isascii():
        mf = pat_fold.search(translit_fold(norm_text))
        if mf:
            return mf.group(0), mf.start()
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
    phrase_tuple = exact_phrases if isinstance(exact_phrases, tuple) else tuple(exact_phrases)
    pat_norm, pat_fold = _compile_phrase_group(phrase_tuple)
    if pat_norm is not None:
        for m in pat_norm.finditer(norm):
            if not is_clause_negated(norm, m.start(), match_end=m.end()):
                snippet = unquoted[max(0, m.start() - 20) : m.end() + 40].strip() or unquoted[:120]
                hits.append((m.group(0), 1.0, snippet))
                return hits
    if pat_fold is not None:
        folded = translit_fold(norm)
        for mf in pat_fold.finditer(folded):
            if not is_clause_negated(folded, mf.start(), match_end=mf.end()):
                snippet = unquoted[:120]
                hits.append((mf.group(0), 1.0, snippet))
                return hits

    if fuzzy_phrases:
        best = fuzzy_contains_phrase(norm, fuzzy_phrases, threshold=gray_threshold)
        if best is not None:
            phrase, score = best
            p_norm = normalize_text(phrase)
            anchor = norm.find(p_norm.split()[0])
            if anchor >= 0 and is_clause_negated(norm, anchor, match_end=anchor + len(p_norm)):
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
