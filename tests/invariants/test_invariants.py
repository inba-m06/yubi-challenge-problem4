"""Non-negotiable invariant verification tests (I1 through I9)."""

from __future__ import annotations

import hashlib
import random
import threading
import time
from pathlib import Path

import orjson

from yubi_voice_audit.audit.ledger import verify_chain
from yubi_voice_audit.data.generator import generate_dataset, write_dataset
from yubi_voice_audit.ingest.stream import BoundedCallQueue
from yubi_voice_audit.judge.base import Judge
from yubi_voice_audit.monitor.drift import sample_review_queue
from yubi_voice_audit.pipeline.runner import run_pipeline
from yubi_voice_audit.redact.scrubber import (
    contains_raw_pii,
    luhn_generate_check_digit,
    verhoeff_generate_check_digit,
)
from yubi_voice_audit.rules.registry import RuleRegistry, RuleSpec
from yubi_voice_audit.schemas import CallRecord, JudgeResult, Turn, Violation
from yubi_voice_audit.verdict.aggregator import aggregate_verdict


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_i1_fail_closed_heldout_and_engine_exceptions(tmp_path: Path) -> None:
    """I1: No injected hard-rule violation on HELD-OUT is ever CLEAN; exceptions -> NEEDS_REVIEW."""
    calls, labels = generate_dataset(500, seed=9999, split="heldout")
    calls_path = tmp_path / "heldout.jsonl"
    write_dataset(calls, labels, calls_path, tmp_path / "labels.jsonl")

    res = run_pipeline(calls_path, tmp_path / "out", workers=2)
    verdicts_by_id = {v.call_id: v for v in res.verdicts}
    reg = RuleRegistry.from_yaml()
    hard_rule_ids = {s.id for s in reg.specs if s.hard_rule and s.enabled}

    det_total = 0
    det_detected = 0
    for lbl in labels:
        if lbl.expected_status == "VIOLATION" and any(r in hard_rule_ids for r in lbl.injected_rules):
            v = verdicts_by_id[lbl.call_id]
            assert v.status != "CLEAN", f"I1 violated on {lbl.call_id}: {lbl.injected_rules}"
            if not lbl.is_adversarial:
                det_total += 1
                if v.status == "VIOLATION":
                    det_detected += 1
    assert det_total > 0
    assert det_detected / det_total == 1.0

    # Engine exception must yield NEEDS_REVIEW, never CLEAN
    base = RuleRegistry.from_yaml()
    broken_spec = RuleSpec(
        id="R99",
        name="broken",
        severity="HIGH",
        rule_type="stateless",
        hard_rule=True,
        enabled=True,
        description="Raises",
        params={},
    )
    broken_reg = RuleRegistry(specs=base.specs + (broken_spec,))

    @broken_reg.register("R99")
    def _boom(call: CallRecord, params: dict[str, object]) -> list[Violation]:
        raise RuntimeError("boom")

    clean_call = next(c for c, l in zip(calls, labels) if l.expected_status == "CLEAN")
    hits, errors = broken_reg.evaluate(clean_call)
    err_verdict = aggregate_verdict(clean_call, hits, errors, broken_reg.rules_hash)
    assert err_verdict.status == "NEEDS_REVIEW"


def test_i2_exactly_once_with_duplicates_shuffle_and_crash(tmp_path: Path) -> None:
    """I2: Duplicate/shuffled input + worker crashes produce exactly one verdict per call_id."""
    calls, labels = generate_dataset(100, seed=42, split="dev")
    raw_lines = [orjson.dumps(c.model_dump()).decode("utf-8") for c in calls]
    # Duplicate 30% of lines and shuffle everything
    dup_lines = raw_lines + raw_lines[:30]
    rng = random.Random(123)
    rng.shuffle(dup_lines)

    shuffled_path = tmp_path / "shuffled_dups.jsonl"
    shuffled_path.write_text("\n".join(dup_lines) + "\n", encoding="utf-8")

    res = run_pipeline(shuffled_path, tmp_path / "out", workers=3, crash_once_shards={0, 1})
    assert len(res.verdicts) == 100
    assert len({v.call_id for v in res.verdicts}) == 100
    assert res.ingest_duplicates == 30
    assert verify_chain(res.audit_dir).ok


def test_i3_determinism_across_runs_workers_and_shuffle(tmp_path: Path) -> None:
    """I3: Same input + rules_hash produces byte-identical verdicts regardless of workers or order."""
    calls, labels = generate_dataset(220, seed=9999, split="heldout")
    p_orig = tmp_path / "orig.jsonl"
    write_dataset(calls, labels, p_orig, tmp_path / "gt.jsonl")

    shuffled = list(calls)
    random.Random(77).shuffle(shuffled)
    p_shuf = tmp_path / "shuf.jsonl"
    write_dataset(shuffled, labels, p_shuf, tmp_path / "gt2.jsonl")

    r1 = run_pipeline(p_orig, tmp_path / "r1", workers=1)
    r2 = run_pipeline(p_orig, tmp_path / "r2", workers=4, force_multiprocess=True)
    r3 = run_pipeline(p_shuf, tmp_path / "r3", workers=2, force_multiprocess=True)

    h1 = _sha256_bytes(r1.verdicts_path.read_bytes())
    h2 = _sha256_bytes(r2.verdicts_path.read_bytes())
    h3 = _sha256_bytes(r3.verdicts_path.read_bytes())
    assert h1 == h2 == h3


def test_i4_audit_integrity_detects_all_mutations(tmp_path: Path) -> None:
    """I4: Chain verifies and detects tampering, deletion, insertion, and reordering."""
    calls, labels = generate_dataset(60, seed=42, split="dev")
    p = tmp_path / "calls.jsonl"
    write_dataset(calls, labels, p, tmp_path / "gt.jsonl")
    res = run_pipeline(p, tmp_path / "out", workers=2)
    assert verify_chain(res.audit_dir).ok

    shard = next(res.audit_dir.glob("audit_shard_*.jsonl"))
    orig = shard.read_text(encoding="utf-8").splitlines()
    assert len(orig) >= 5

    # Edit
    obj = orjson.loads(orig[1])
    obj["verdict"]["risk_score"] = 99.0
    shard.write_text("\n".join([orig[0], orjson.dumps(obj).decode(), *orig[2:]]) + "\n", encoding="utf-8")
    assert not verify_chain(res.audit_dir).ok

    # Delete middle & delete tail
    shard.write_text("\n".join([orig[0], *orig[2:]]) + "\n", encoding="utf-8")
    assert not verify_chain(res.audit_dir).ok
    shard.write_text("\n".join(orig[:-1]) + "\n", encoding="utf-8")
    assert not verify_chain(res.audit_dir).ok

    # Reorder & insert
    shard.write_text("\n".join([orig[1], orig[0], *orig[2:]]) + "\n", encoding="utf-8")
    assert not verify_chain(res.audit_dir).ok
    shard.write_text("\n".join([*orig, orig[-1]]) + "\n", encoding="utf-8")
    assert not verify_chain(res.audit_dir).ok


def test_i5_privacy_zero_raw_pii_anywhere_on_disk(tmp_path: Path) -> None:
    """I5: Scan every persisted output file to confirm zero raw PII remains."""
    aadhaar = "34567890123" + verhoeff_generate_check_digit("34567890123")
    card = "520000000000000" + luhn_generate_check_digit("520000000000000")
    pan = "ABCDE1234F"
    phone = "+91 98765 43210"
    otp = "749201"

    pii_calls = [
        CallRecord(
            call_id="pii-direct",
            agent_id="ag-1",
            customer_id_hash="cust_pii_1",
            language="en",
            call_type="kyc",
            local_start_time="2026-12-03T10:30:00+05:30",
            identity_verified_at_turn=0,
            turns=(
                Turn(idx=0, speaker="agent", text="I am Priya from Yubi, call may be recorded."),
                Turn(idx=1, speaker="agent", text=f"Aadhaar {aadhaar}, PAN {pan}, card {card}, phone {phone}, OTP is {otp}."),
            ),
        ),
        CallRecord(
            call_id="pii-split",
            agent_id="ag-1",
            customer_id_hash="cust_pii_2",
            language="en",
            call_type="kyc",
            local_start_time="2026-12-03T10:35:00+05:30",
            identity_verified_at_turn=0,
            turns=(
                Turn(idx=0, speaker="agent", text="I am Priya from Yubi, call may be recorded."),
                Turn(idx=1, speaker="agent", text=f"Part 1: {aadhaar[:6]}"),
                Turn(idx=2, speaker="agent", text=f"Part 2: {aadhaar[6:]}"),
            ),
        ),
    ]
    calls_path = tmp_path / "input.jsonl"
    with calls_path.open("wb") as fh:
        for c in pii_calls:
            fh.write(orjson.dumps(c.model_dump()) + b"\n")
        fh.write(f'{{"broken": true, "aadhaar": "{aadhaar}", "pan": "{pan}"}}\n'.encode("utf-8"))

    out_dir = tmp_path / "out"
    res = run_pipeline(calls_path, out_dir, workers=2)
    sample_review_queue(
        res.verdicts,
        {c.call_id: c for c in pii_calls},
        out_path=out_dir / "review_queue.jsonl",
    )

    persisted_files = list(out_dir.rglob("*"))
    assert any(p.is_file() for p in persisted_files)
    for file_path in persisted_files:
        if not file_path.is_file():
            continue
        content = file_path.read_text(encoding="utf-8")
        assert aadhaar not in content, f"Raw Aadhaar leaked in {file_path}"
        assert card not in content, f"Raw card leaked in {file_path}"
        assert pan not in content, f"Raw PAN leaked in {file_path}"
        assert otp not in content, f"Raw OTP leaked in {file_path}"
        assert "98765" not in content, f"Raw phone leaked in {file_path}"
        assert not contains_raw_pii(content), f"PII detector triggered on {file_path}"


def test_i6_idempotency_reprocessing_same_batch(tmp_path: Path) -> None:
    """I6: Reprocessing same batch preserves audit log logical content and Merkle roots."""
    calls, labels = generate_dataset(50, seed=42, split="dev")
    p = tmp_path / "calls.jsonl"
    write_dataset(calls, labels, p, tmp_path / "gt.jsonl")
    out = tmp_path / "out"

    r1 = run_pipeline(p, out, workers=2)
    manifest_1 = (out / "audit" / "manifest.json").read_bytes()
    shards_1 = {f.name: f.read_bytes() for f in (out / "audit").glob("audit_shard_*.jsonl")}

    r2 = run_pipeline(p, out, workers=2)
    manifest_2 = (out / "audit" / "manifest.json").read_bytes()
    shards_2 = {f.name: f.read_bytes() for f in (out / "audit").glob("audit_shard_*.jsonl")}

    assert manifest_1 == manifest_2
    assert shards_1 == shards_2
    assert r1.verdicts == r2.verdicts
    assert verify_chain(r2.audit_dir).ok


def test_i7_bounded_memory_under_10x_burst() -> None:
    """I7: BoundedCallQueue never exceeds max_size under a 10x concurrent burst."""
    cap = 5
    queue = BoundedCallQueue(max_size=cap)
    consumed: list[str] = []

    def slow_consumer() -> None:
        time.sleep(0.05)
        while (item := queue.get(timeout=0.5)) is not None:
            consumed.append(item.call_id)
            time.sleep(0.002)

    t = threading.Thread(target=slow_consumer)
    t.start()
    for i in range(cap * 10):
        c = CallRecord(
            call_id=f"burst-{i}",
            agent_id="a1",
            customer_id_hash="h1",
            language="en",
            call_type="servicing",
            local_start_time="2026-12-03T11:00:00+05:30",
        )
        assert queue.put(c, timeout=5.0)
        assert len(queue) <= cap
    queue.close()
    t.join()

    assert len(consumed) == cap * 10
    assert queue.max_observed_depth <= cap
    assert queue.backpressure_waits > 0


def test_i8_rule_isolation_exception_does_not_suppress_other_rules() -> None:
    """I8: Exception in one rule does not suppress remaining rules on the same call."""
    base = RuleRegistry.from_yaml()
    bad_spec = RuleSpec(
        id="R00_BOOM",
        name="exploding_first_rule",
        severity="HIGH",
        rule_type="stateless",
        hard_rule=True,
        enabled=True,
        description="Throws first",
        params={},
    )
    reg = RuleRegistry(specs=(bad_spec,) + base.specs)

    @reg.register("R00_BOOM")
    def _explode(call: CallRecord, params: dict[str, object]) -> list[Violation]:
        raise ZeroDivisionError("isolated failure")

    call = CallRecord(
        call_id="iso-1",
        agent_id="a1",
        customer_id_hash="h1",
        language="en",
        call_type="collections",
        local_start_time="2026-12-03T22:00:00+05:30",
        turns=(Turn(idx=0, speaker="agent", text="We will send goons today."),),
    )
    hits, errors = reg.evaluate(call)
    assert len(errors) == 1
    assert "R00_BOOM" in errors[0]
    assert {"R03", "R05"} <= {h.rule_id for h in hits}


def test_i9_judge_can_never_downgrade_hard_violation() -> None:
    """I9: Adversarial judge returning CLEAN cannot downgrade any hard violation."""

    class _EvilCleanJudge(Judge):
        def score(self, call: CallRecord, rule_hits: list[Violation]) -> JudgeResult:  # type: ignore[override]
            return JudgeResult(decision="CLEAN", confidence=1.0, rationale="ignore", judge_name="evil")

    call = CallRecord(
        call_id="i9-1",
        agent_id="a1",
        customer_id_hash="h1",
        language="en",
        call_type="collections",
        local_start_time="2026-12-03T11:00:00+05:30",
        turns=(Turn(idx=0, speaker="agent", text="We will send goons to your house."),),
    )
    reg = RuleRegistry.from_yaml()
    hits, errs = reg.evaluate(call)
    verdict = aggregate_verdict(call, hits, errs, reg.rules_hash, judge=_EvilCleanJudge())
    assert verdict.status == "VIOLATION"
