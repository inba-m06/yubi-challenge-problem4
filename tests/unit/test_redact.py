"""Unit tests for PII detection, checksum validation, and irreversible redaction."""

from __future__ import annotations

from yubi_voice_audit.redact.scrubber import (
    contains_raw_pii,
    luhn_generate_check_digit,
    luhn_validate,
    redact_call,
    redact_text,
    verhoeff_generate_check_digit,
    verhoeff_validate,
)
from yubi_voice_audit.schemas import CallRecord, Turn


def test_verhoeff_and_luhn_checksums() -> None:
    """Verify Verhoeff and Luhn generators produce valid checksums and detect flips."""
    aadhaar_prefix = "34567890123"
    aadhaar = aadhaar_prefix + verhoeff_generate_check_digit(aadhaar_prefix)
    assert len(aadhaar) == 12
    assert verhoeff_validate(aadhaar)
    flipped = aadhaar[:-1] + str((int(aadhaar[-1]) + 1) % 10)
    assert not verhoeff_validate(flipped)

    card_prefix = "411111111111111"
    card = card_prefix + luhn_generate_check_digit(card_prefix)
    assert len(card) == 16
    assert luhn_validate(card)
    assert not luhn_validate(card[:-1] + str((int(card[-1]) + 1) % 10))


def test_redact_text_all_pii_types() -> None:
    """Mask Aadhaar, PAN, card, phone, and OTP while keeping benign refs intact."""
    aadhaar = "45678901234" + verhoeff_generate_check_digit("45678901234")
    card = "520000000000000" + luhn_generate_check_digit("520000000000000")
    sample = (
        f"Aadhaar is {aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}, "
        f"PAN is ABCDE1234F, card {card}, phone +91 98765 43210, "
        f"your OTP is 492817, loan ref LN991234, EMI Rs 12500."
    )
    redacted = redact_text(sample)
    assert aadhaar not in redacted
    assert "ABCDE1234F" not in redacted
    assert card not in redacted
    assert "98765" not in redacted
    assert "492817" not in redacted
    assert "LN991234" in redacted
    assert "12500" in redacted
    assert not contains_raw_pii(redacted)


def test_redact_call_handles_split_across_turns() -> None:
    """Split-across-turns Aadhaar is detected and scrubbed across turns."""
    aadhaar = "56789012345" + verhoeff_generate_check_digit("56789012345")
    call = CallRecord(
        call_id="call-split-1",
        agent_id="ag-1",
        customer_id_hash="cust_1",
        language="en",
        call_type="kyc",
        local_start_time="2026-12-03T10:00:00+05:30",
        turns=(
            Turn(idx=0, speaker="agent", text=f"First half is {aadhaar[:6]}"),
            Turn(idx=1, speaker="customer", text="Okay"),
            Turn(idx=2, speaker="agent", text=f"Second half is {aadhaar[6:]}"),
        ),
    )
    redacted = redact_call(call)
    assert aadhaar[:6] not in redacted.turns[0].text
    assert aadhaar[6:] not in redacted.turns[2].text
    assert "[REDACTED:AADHAAR]" in redacted.turns[0].text
