"""Unit tests for text normalization, de-obfuscation, negation, and quotes."""

from __future__ import annotations

from yubi_voice_audit.rules.normalize import (
    fuzzy_contains_phrase,
    is_clause_negated,
    normalize_text,
    strip_quoted_customer_speech,
    translit_fold,
)


def test_normalize_deobfuscates_leetspeak_zw_and_dots() -> None:
    """Zero-width chars, leetspeak, dots, and repeated letters normalize cleanly."""
    assert "threat" in normalize_text("We will thr34t3n and t.h.r.e.a.t and t\u200bhreat")
    assert "goons" in normalize_text("sending g00ns and thhhr34t")
    # Pure numbers must remain untouched by leetspeak
    assert "12500" in normalize_text("Your EMI is 12500 rupees")


def test_negation_and_quoted_customer_speech() -> None:
    """Negations and customer-attributed quotes are cleanly handled."""
    clause = normalize_text("I will not threaten you at all")
    idx = clause.index("threaten")
    assert is_clause_negated(clause, idx)

    unnegated = normalize_text("We will threaten you tomorrow")
    assert not is_clause_negated(unnegated, unnegated.index("threaten"))

    agent_reply = 'When you said "you will send police", that is incorrect.'
    stripped = strip_quoted_customer_speech(agent_reply, ["you will send police to my house"])
    assert "send police" not in stripped.lower()


def test_fuzzy_and_translit_folding() -> None:
    """Fuzzy matcher detects misspellings and translit_fold handles phonetic variants."""
    norm = normalize_text("we will haras you at work")
    match = fuzzy_contains_phrase(norm, ["harass you"], threshold=82)
    assert match is not None
    assert translit_fold("aapka bhaari nuksaan") == "apka bari nuksan"
