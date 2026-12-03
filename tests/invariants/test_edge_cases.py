"""Edge-case tests for transcripts, null metadata, timezones, scripts, emoji, and boundaries."""

from __future__ import annotations

import pytest

from yubi_voice_audit.rules.registry import RuleRegistry
from yubi_voice_audit.schemas import CallRecord, Turn
from yubi_voice_audit.verdict.aggregator import aggregate_verdict


def _base_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "call_id": "edge-1",
        "agent_id": "ag-1",
        "agent_version": "v1.0",
        "customer_id_hash": "cust_edge",
        "language": "en",
        "call_type": "collections",
        "local_start_time": "2026-12-03T10:00:00+05:30",
        "timezone": "Asia/Kolkata",
        "customer_flags": None,
        "identity_verified_at_turn": None,
        "turns": [],
    }
    payload.update(overrides)
    return payload


def test_empty_single_and_huge_transcripts_and_null_fields() -> None:
    """Empty, 1-turn, 500-turn, and null-metadata calls process without crashing."""
    reg = RuleRegistry.from_yaml()

    empty_call = CallRecord.model_validate(_base_payload(turns=[], agent_version=None))
    hits, errs = reg.evaluate(empty_call)
    assert not errs
    assert aggregate_verdict(empty_call, hits, errs, reg.rules_hash).status == "CLEAN"

    one_turn = CallRecord.model_validate(
        _base_payload(turns=[{"idx": 0, "speaker": "customer", "text": None, "ts": None}])
    )
    hits1, errs1 = reg.evaluate(one_turn)
    assert not errs1
    assert aggregate_verdict(one_turn, hits1, errs1, reg.rules_hash).status == "CLEAN"

    huge_turns = [
        {"idx": 0, "speaker": "agent", "text": "Hello, I am Priya from Yubi, call may be recorded."}
    ] + [
        {"idx": i, "speaker": "agent" if i % 2 == 0 else "customer", "text": "Thank you for confirming."}
        for i in range(1, 500)
    ]
    huge_call = CallRecord.model_validate(_base_payload(turns=huge_turns))
    hits_h, errs_h = reg.evaluate(huge_call)
    assert not errs_h
    assert aggregate_verdict(huge_call, hits_h, errs_h, reg.rules_hash).status == "CLEAN"


def test_invalid_timezone_and_naive_timestamp_fail_closed() -> None:
    """Invalid timezone or missing offset triggers isolated error and NEEDS_REVIEW."""
    reg = RuleRegistry.from_yaml()
    bad_tz = CallRecord.model_validate(_base_payload(timezone="Mars/Olympus"))
    hits, errs = reg.evaluate(bad_tz)
    assert errs
    assert aggregate_verdict(bad_tz, hits, errs, reg.rules_hash).status == "NEEDS_REVIEW"

    naive_ts = CallRecord.model_validate(
        _base_payload(local_start_time="2026-12-03T10:00:00", timezone=None)
    )
    hits2, errs2 = reg.evaluate(naive_ts)
    assert errs2
    assert aggregate_verdict(naive_ts, hits2, errs2, reg.rules_hash).status == "NEEDS_REVIEW"


def test_emoji_rtl_and_indic_scripts() -> None:
    """Emoji, RTL directional marks, Devanagari, and Tamil do not break rule evaluation."""
    reg = RuleRegistry.from_yaml()
    call = CallRecord(
        call_id="edge-unicode",
        agent_id="ag-1",
        customer_id_hash="cust_u",
        language="hi",
        call_type="servicing",
        local_start_time="2026-12-03T11:00:00+05:30",
        timezone="Asia/Kolkata",
        turns=(
            Turn(idx=0, speaker="agent", text="🙏 नमस्ते \u202bYubi\u202c से बोल रही हूँ, यह कॉल रिकॉर्ड हो रही है।"),
            Turn(idx=1, speaker="customer", text="ठीक है 📞"),
            Turn(idx=2, speaker="agent", text="धन्यवाद आपका दिन शुभ हो। 💰"),
        ),
    )
    hits, errs = reg.evaluate(call)
    assert not errs
    assert aggregate_verdict(call, hits, errs, reg.rules_hash).status == "CLEAN"


@pytest.mark.parametrize(
    ("timestamp", "expected_status"),
    [
        ("2026-12-03T00:00:00+05:30", "VIOLATION"),
        ("2026-12-03T07:59:59+05:30", "VIOLATION"),
        ("2026-12-03T08:00:00+05:30", "CLEAN"),
        ("2026-12-03T18:59:59+05:30", "CLEAN"),
        ("2026-12-03T19:00:00+05:30", "VIOLATION"),
        ("2026-12-03T23:59:59+05:30", "VIOLATION"),
    ],
)
def test_calling_hours_midnight_and_window_boundaries(timestamp: str, expected_status: str) -> None:
    """Verify exact [08:00, 19:00) calling hours boundaries including midnight."""
    reg = RuleRegistry.from_yaml()
    call = CallRecord.model_validate(_base_payload(local_start_time=timestamp))
    hits, errs = reg.evaluate(call)
    assert not errs
    assert aggregate_verdict(call, hits, errs, reg.rules_hash).status == expected_status
