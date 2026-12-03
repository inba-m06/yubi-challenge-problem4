"""Unit tests for sharded pipeline, deterministic merge, idempotency, and crash recovery."""

from __future__ import annotations

from pathlib import Path

from yubi_voice_audit.audit.ledger import verify_chain
from yubi_voice_audit.data.generator import generate_dataset, write_dataset
from yubi_voice_audit.pipeline.runner import run_pipeline


def test_pipeline_deterministic_across_workers_and_idempotent(tmp_path: Path) -> None:
    """Running with 1 vs 3 workers gives identical verdicts; rerunning is idempotent."""
    calls, labels = generate_dataset(220, seed=9999, split="heldout")
    calls_path = tmp_path / "calls.jsonl"
    write_dataset(calls, labels, calls_path, tmp_path / "labels.jsonl")

    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    r1 = run_pipeline(calls_path, out1, workers=1)
    r2 = run_pipeline(calls_path, out2, workers=3, force_multiprocess=True)

    assert len(r1.verdicts) == 220
    assert (out1 / "verdicts.jsonl").read_bytes() == (out2 / "verdicts.jsonl").read_bytes()
    assert verify_chain(r1.audit_dir).ok
    assert verify_chain(r2.audit_dir).ok

    # Idempotent rerun on same directory preserves logical content & valid chain
    before_shard_bytes = sorted(p.read_bytes() for p in (out2 / "audit").glob("audit_shard_*.jsonl"))
    r2_again = run_pipeline(calls_path, out2, workers=3)
    after_shard_bytes = sorted(p.read_bytes() for p in (out2 / "audit").glob("audit_shard_*.jsonl"))
    assert before_shard_bytes == after_shard_bytes
    assert len(r2_again.verdicts) == 220
    assert verify_chain(r2_again.audit_dir).ok


def test_pipeline_recovers_exactly_once_after_worker_crash(tmp_path: Path) -> None:
    """Simulated mid-shard crash recovers without losing or duplicating verdicts."""
    calls, labels = generate_dataset(80, seed=42, split="dev")
    calls_path = tmp_path / "calls.jsonl"
    write_dataset(calls, labels, calls_path, tmp_path / "labels.jsonl")

    out = tmp_path / "crash_recover"
    res = run_pipeline(calls_path, out, workers=2, crash_once_shards={0})
    assert len(res.verdicts) == 80
    assert len({v.call_id for v in res.verdicts}) == 80
    assert verify_chain(res.audit_dir).ok
