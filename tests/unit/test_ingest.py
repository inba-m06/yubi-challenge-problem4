"""Unit tests for bounded queue ingestion, dedupe, and dead-letter handling."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from yubi_voice_audit.ingest.stream import (
    BoundedCallQueue,
    DeadLetterQueue,
    ingest_lines,
)
from yubi_voice_audit.redact.scrubber import contains_raw_pii, verhoeff_generate_check_digit
from yubi_voice_audit.schemas import CallRecord, Turn


def _valid_call_json(call_id: str = "call-001") -> str:
    return (
        '{"call_id":"' + call_id + '","agent_id":"ag-1","agent_version":"v1",'
        '"customer_id_hash":"cust_abc","language":"en","call_type":"collections",'
        '"local_start_time":"2026-12-03T10:00:00+05:30",'
        '"customer_flags":{"dnc":false,"consented_recording":true,"minor_suspected":false,"vulnerable":false},'
        '"identity_verified_at_turn":1,'
        '"turns":[{"idx":0,"speaker":"agent","text":"Hello from Yubi","ts":"2026-12-03T10:00:05+05:30"}]}'
    )


def test_ingest_dedupe_and_dlq_redaction(tmp_path: Path) -> None:
    """Duplicate call_ids are deduplicated and malformed records are PII-scrubbed into DLQ."""
    dlq_path = tmp_path / "dlq.jsonl"
    dlq = DeadLetterQueue(path=dlq_path)
    queue = BoundedCallQueue(max_size=10)
    aadhaar = "23456789012" + verhoeff_generate_check_digit("23456789012")
    bad_line = f'{{"bad_record": true, "aadhaar": "{aadhaar}", "call_type": "invalid"}}'
    lines = [
        _valid_call_json("call-001"),
        _valid_call_json("call-001"),  # duplicate
        "{not json",
        bad_line,
        _valid_call_json("call-002"),
    ]
    stats = ingest_lines(lines, queue=queue, dlq=dlq)
    queue.close()

    assert stats.total_lines == 5
    assert stats.accepted == 2
    assert stats.duplicates == 1
    assert stats.dead_lettered == 2
    assert len(dlq.records) == 2

    dlq_text = dlq_path.read_text(encoding="utf-8")
    assert not contains_raw_pii(dlq_text)
    assert aadhaar not in dlq_text
    assert "[REDACTED:AADHAAR]" in dlq_text

    items: list[CallRecord] = []
    while (item := queue.get(timeout=0.1)) is not None:
        items.append(item)
    assert [c.call_id for c in items] == ["call-001", "call-002"]


def test_bounded_queue_backpressure() -> None:
    """Queue depth never exceeds max_size under producer burst."""
    queue = BoundedCallQueue(max_size=3)
    consumed: list[str] = []

    def consumer() -> None:
        time.sleep(0.05)
        while (item := queue.get(timeout=0.5)) is not None:
            consumed.append(item.call_id)
            time.sleep(0.005)

    t = threading.Thread(target=consumer)
    t.start()
    for i in range(15):
        call = CallRecord(
            call_id=f"c-{i}",
            agent_id="a1",
            customer_id_hash="h1",
            language="en",
            call_type="servicing",
            local_start_time="2026-12-03T11:00:00+05:30",
            turns=(Turn(idx=0, speaker="agent", text="Hi"),),
        )
        assert queue.put(call, timeout=2.0)
    queue.close()
    t.join()

    assert len(consumed) == 15
    assert queue.max_observed_depth <= 3
    assert queue.backpressure_waits > 0
