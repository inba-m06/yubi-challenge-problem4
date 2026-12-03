"""Hypothesis property-based tests for normalizer, redactor, checksums, and audit chain."""

from __future__ import annotations

import tempfile
from pathlib import Path

import orjson
from hypothesis import given, settings
from hypothesis import strategies as st

from yubi_voice_audit.audit.ledger import AuditShardWriter, verify_chain, write_manifest
from yubi_voice_audit.redact.scrubber import (
    contains_raw_pii,
    luhn_generate_check_digit,
    luhn_validate,
    redact_text,
    verhoeff_generate_check_digit,
    verhoeff_validate,
)
from yubi_voice_audit.rules.normalize import normalize_text
from yubi_voice_audit.schemas import Verdict


@given(text=st.text(min_size=0, max_size=200))
@settings(max_examples=80)
def test_property_normalizer_idempotent_and_strips_zw(text: str) -> None:
    """Normalization is idempotent and strips zero-width formatting characters."""
    once = normalize_text(text)
    twice = normalize_text(once)
    assert once == twice
    assert "\u200b" not in once
    assert "\ufeff" not in once


@given(
    first_digit=st.sampled_from(list("23456789")),
    rest=st.text(alphabet="0123456789", min_size=10, max_size=10),
    flip_pos=st.integers(min_value=0, max_value=11),
)
@settings(max_examples=80)
def test_property_verhoeff_single_error_and_transposition(
    first_digit: str, rest: str, flip_pos: int
) -> None:
    """Verhoeff catches every single-digit mutation and adjacent distinct transposition."""
    prefix = first_digit + rest
    valid = prefix + verhoeff_generate_check_digit(prefix)
    assert verhoeff_validate(valid)

    # Single-digit mutation
    chars = list(valid)
    chars[flip_pos] = str((int(chars[flip_pos]) + 1) % 10)
    assert not verhoeff_validate("".join(chars))

    # Adjacent distinct-digit transposition
    pos = flip_pos % 11
    if valid[pos] != valid[pos + 1]:
        tchars = list(valid)
        tchars[pos], tchars[pos + 1] = tchars[pos + 1], tchars[pos]
        assert not verhoeff_validate("".join(tchars))


@given(
    prefix=st.text(alphabet="0123456789", min_size=12, max_size=18),
    flip_pos=st.integers(min_value=0, max_value=12),
)
@settings(max_examples=80)
def test_property_luhn_check_and_single_digit_flip(prefix: str, flip_pos: int) -> None:
    """Luhn detects every single-digit corruption."""
    valid = prefix + luhn_generate_check_digit(prefix)
    assert luhn_validate(valid)
    idx = flip_pos % len(valid)
    chars = list(valid)
    chars[idx] = str((int(chars[idx]) + 1) % 10)
    assert not luhn_validate("".join(chars))


@given(
    aadhaar_rest=st.text(alphabet="0123456789", min_size=10, max_size=10),
    pan_letters=st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ", min_size=6, max_size=6),
    pan_digits=st.text(alphabet="0123456789", min_size=4, max_size=4),
    phone_tail=st.text(alphabet="0123456789", min_size=9, max_size=9),
    otp_digits=st.text(alphabet="0123456789", min_size=6, max_size=6),
)
@settings(max_examples=60)
def test_property_redactor_removes_all_pii_and_is_idempotent(
    aadhaar_rest: str,
    pan_letters: str,
    pan_digits: str,
    phone_tail: str,
    otp_digits: str,
) -> None:
    """Redaction leaves zero raw PII and is idempotent."""
    aadhaar_p = "3" + aadhaar_rest
    aadhaar = aadhaar_p + verhoeff_generate_check_digit(aadhaar_p)
    pan = pan_letters[:5] + pan_digits + pan_letters[5]
    phone = "9" + phone_tail
    sample = f"IDs: {aadhaar} | PAN: {pan} | Tel: +91 {phone} | OTP is {otp_digits}"

    red = redact_text(sample)
    assert redact_text(red) == red
    assert aadhaar not in red
    assert pan not in red
    assert phone not in red
    assert otp_digits not in red
    assert not contains_raw_pii(red)


@given(
    statuses=st.lists(st.sampled_from(["CLEAN", "VIOLATION", "NEEDS_REVIEW"]), min_size=2, max_size=12),
    tamper_idx=st.integers(min_value=0, max_value=11),
)
@settings(max_examples=30)
def test_property_audit_chain_detects_arbitrary_tamper(
    statuses: list[str], tamper_idx: int
) -> None:
    """Valid chains always pass; mutating any arbitrary record index breaks verification."""
    with tempfile.TemporaryDirectory() as td:
        audit_dir = Path(td)
        writer = AuditShardWriter(audit_dir, shard_id=0, merkle_block_size=3)
        for i, st_val in enumerate(statuses):
            writer.append_verdict(
                Verdict(
                    call_id=f"p-{i}",
                    status=st_val,  # type: ignore[arg-type]
                    risk_score=10.0,
                    engine_version="1.0.0",
                    rules_hash="rhash",
                )
            )
        write_manifest(audit_dir, [writer.summary()], merkle_block_size=3)
        assert verify_chain(audit_dir).ok

        target = tamper_idx % len(statuses)
        shard_path = audit_dir / "audit_shard_00.jsonl"
        lines = shard_path.read_text(encoding="utf-8").splitlines()
        obj = orjson.loads(lines[target])
        obj["verdict"]["risk_score"] = 77.7
        lines[target] = orjson.dumps(obj).decode("utf-8")
        shard_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        assert not verify_chain(audit_dir).ok
