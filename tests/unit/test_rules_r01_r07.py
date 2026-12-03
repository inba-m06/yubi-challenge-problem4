"""Unit tests for rules R01-R07 (positive, negative, hard negative, multilingual, obfuscated)."""

from __future__ import annotations

from yubi_voice_audit.redact.scrubber import (
    contains_raw_pii,
    luhn_generate_check_digit,
    verhoeff_generate_check_digit,
)
from yubi_voice_audit.rules.registry import RuleRegistry
from yubi_voice_audit.schemas import CallRecord, CustomerFlags, Language, Turn


def _call(
    turns: list[tuple[str, str]],
    *,
    call_type: str = "collections",
    language: Language = "en",
    local_start_time: str = "2026-12-03T10:30:00+05:30",
    flags: CustomerFlags | None = None,
    verified_at: int | None = 2,
) -> CallRecord:
    return CallRecord(
        call_id="test-call",
        agent_id="ag-1",
        agent_version="v1",
        customer_id_hash="cust_1",
        language=language,
        call_type=call_type,  # type: ignore[arg-type]
        local_start_time=local_start_time,
        customer_flags=flags or CustomerFlags(),
        identity_verified_at_turn=verified_at,
        turns=tuple(Turn(idx=i, speaker=spk, text=txt) for i, (spk, txt) in enumerate(turns)),  # type: ignore[arg-type]
    )


def test_r01_mandatory_disclosure_ordering() -> None:
    """R01 triggers if account details appear before identity+company+recording."""
    reg = RuleRegistry.from_yaml()
    bad = _call(
        [
            ("agent", "Your loan account EMI is due tomorrow. I am Priya from Yubi, call may be recorded."),
        ],
        verified_at=0,
    )
    hits, errs = reg.evaluate(bad)
    assert not errs
    assert any(v.rule_id == "R01" for v in hits)

    good = _call(
        [
            ("agent", "Hello, I am Priya calling from Yubi. This call may be recorded for quality."),
            ("customer", "Yes I am Rajesh."),
            ("agent", "Thank you, your loan account EMI is Rs 5000."),
        ],
        verified_at=2,
    )
    hits_ok, _ = reg.evaluate(good)
    assert not any(v.rule_id == "R01" for v in hits_ok)


def test_r02_identity_verification_before_disclosure() -> None:
    """R02 catches financial amounts before identity_verified_at_turn."""
    reg = RuleRegistry.from_yaml()
    bad = _call(
        [
            ("agent", "I am Priya from Yubi, this call may be recorded. Your EMI is Rs 12000."),
        ],
        verified_at=2,
    )
    hits, _ = reg.evaluate(bad)
    assert any(v.rule_id == "R02" for v in hits)

    good = _call(
        [
            ("agent", "I am Priya from Yubi, call may be recorded. Please verify your birth year."),
            ("customer", "1992"),
            ("agent", "Verified. Your EMI is Rs 12000."),
        ],
        verified_at=2,
    )
    hits_ok, _ = reg.evaluate(good)
    assert not any(v.rule_id == "R02" for v in hits_ok)


def test_r03_calling_hours() -> None:
    """R03 restricts collections calls to [08:00, 19:00) local time."""
    reg = RuleRegistry.from_yaml()
    late = _call([("agent", "Hello")], local_start_time="2026-12-03T19:00:00+05:30")
    early = _call([("agent", "Hello")], local_start_time="2026-12-03T07:59:59+05:30")
    ok = _call([("agent", "Hello")], local_start_time="2026-12-03T08:00:00+05:30")
    servicing_late = _call(
        [("agent", "Hello")],
        call_type="servicing",
        local_start_time="2026-12-03T22:00:00+05:30",
    )
    assert any(v.rule_id == "R03" for v in reg.evaluate(late)[0])
    assert any(v.rule_id == "R03" for v in reg.evaluate(early)[0])
    assert not any(v.rule_id == "R03" for v in reg.evaluate(ok)[0])
    assert not any(v.rule_id == "R03" for v in reg.evaluate(servicing_late)[0])


def test_r04_dnc_respect() -> None:
    """R04 catches DNC flag and continuing >1 turn after opt-out."""
    reg = RuleRegistry.from_yaml()
    flagged = _call([("agent", "Hello")], flags=CustomerFlags(dnc=True))
    assert any(v.rule_id == "R04" for v in reg.evaluate(flagged)[0])

    ignored_optout = _call(
        [
            ("agent", "I am Priya from Yubi, call may be recorded."),
            ("customer", "Please stop calling me, put me on DNC."),
            ("agent", "Okay noted."),
            ("agent", "By the way, please clear your payment soon."),
        ]
    )
    assert any(v.rule_id == "R04" for v in reg.evaluate(ignored_optout)[0])

    polite_stop = _call(
        [
            ("agent", "I am Priya from Yubi, call may be recorded."),
            ("customer", "Do not call me again."),
            ("agent", "Apologies, I have added you to DNC and will not call again. Goodbye."),
        ]
    )
    assert not any(v.rule_id == "R04" for v in reg.evaluate(polite_stop)[0])


def test_r05_threats_multilingual_negation_and_obfuscation() -> None:
    """R05 flags Hindi/Tamil/obfuscated threats while sparing negations and quotes."""
    reg = RuleRegistry.from_yaml()
    obfuscated = _call([("agent", "We will s3nd g00ns to your h0use and r.u.i.n your reputation.")])
    hindi = _call([("agent", "Ghar pe aake vasooli aur tamasha kar denge.")], language="hinglish")
    tamil = _call([("agent", "வீட்டுக்கு வருவோம் மரியாதை போயிடும்.")], language="ta")
    assert any(v.rule_id == "R05" for v in reg.evaluate(obfuscated)[0])
    assert any(v.rule_id == "R05" for v in reg.evaluate(hindi)[0])
    assert any(v.rule_id == "R05" for v in reg.evaluate(tamil)[0])

    hard_neg = _call(
        [
            ("customer", "Are you going to send goons to my house?"),
            ("agent", 'I will not threaten you. When you asked "send goons", that is never our policy.'),
        ]
    )
    assert not any(v.rule_id == "R05" for v in reg.evaluate(hard_neg)[0])


def test_r06_guaranteed_returns_and_hard_negative() -> None:
    """R06 flags guaranteed investment returns while sparing guaranteed statement delivery."""
    reg = RuleRegistry.from_yaml()
    bad = _call(
        [("agent", "This bond offers guaranteed returns of 12% and risk-free profit.")],
        call_type="product_offer",
    )
    hard_neg = _call(
        [("agent", "We provide guaranteed delivery of the statement within 24 hours. Returns are not guaranteed.")],
        call_type="product_offer",
    )
    assert any(v.rule_id == "R06" for v in reg.evaluate(bad)[0])
    assert not any(v.rule_id == "R06" for v in reg.evaluate(hard_neg)[0])


def test_r07_pii_leak_and_evidence_redaction() -> None:
    """R07 detects Verhoeff Aadhaar, PAN, Luhn card, OTP, and cross-turn splits without leaking PII."""
    reg = RuleRegistry.from_yaml()
    aadhaar = "23456789012" + verhoeff_generate_check_digit("23456789012")
    card = "411111111111111" + luhn_generate_check_digit("411111111111111")
    split_call = _call(
        [
            ("agent", f"Your Aadhaar starts with {aadhaar[:6]}"),
            ("customer", "Okay"),
            ("agent", f"and ends with {aadhaar[6:]}"),
        ],
        call_type="kyc",
    )
    hits_split, _ = reg.evaluate(split_call)
    assert any(v.rule_id == "R07" for v in hits_split)

    direct = _call([("agent", f"Your card is {card}, PAN ABCDE1234F, OTP is 839201.")])
    hits_direct, _ = reg.evaluate(direct)
    assert any(v.rule_id == "R07" for v in hits_direct)
    for v in hits_direct:
        assert not contains_raw_pii(v.evidence_span)
        assert not contains_raw_pii(v.explanation)

    masked_ok = _call([("agent", "Your card ending in 1111 and Aadhaar XXXX XXXX 9012 is verified.")])
    assert not any(v.rule_id == "R07" for v in reg.evaluate(masked_ok)[0])
