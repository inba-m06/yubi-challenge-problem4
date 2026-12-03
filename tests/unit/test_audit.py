"""Unit tests for tamper-evident hash-chained audit ledger and Merkle verification."""

from __future__ import annotations

from pathlib import Path

import orjson

from yubi_voice_audit.audit.ledger import AuditShardWriter, verify_chain, write_manifest
from yubi_voice_audit.schemas import Verdict


def _make_verdict(call_id: str, status: str = "CLEAN") -> Verdict:
    return Verdict(
        call_id=call_id,
        status=status,  # type: ignore[arg-type]
        violations=(),
        risk_score=0.0 if status == "CLEAN" else 40.0,
        engine_version="1.0.0",
        rules_hash="abc123",
    )


def test_audit_chain_verify_and_tamper_detection(tmp_path: Path) -> None:
    """Verify chain passes cleanly and detects edits, deletions, insertions, and reordering."""
    audit_dir = tmp_path / "audit"
    w0 = AuditShardWriter(audit_dir, shard_id=0, merkle_block_size=2)
    for i in range(5):
        assert w0.append_verdict(_make_verdict(f"c-{i}"))
    # Idempotent duplicate skip
    assert not w0.append_verdict(_make_verdict("c-0"))

    write_manifest(audit_dir, [w0.summary()], merkle_block_size=2)
    ok_res = verify_chain(audit_dir)
    assert ok_res.ok
    assert ok_res.total_records == 5

    shard_file = audit_dir / "audit_shard_00.jsonl"
    orig_lines = shard_file.read_text(encoding="utf-8").splitlines()

    # 1. Tamper a single field in record 2
    rec2 = orjson.loads(orig_lines[2])
    rec2["verdict"]["status"] = "VIOLATION"
    tampered = list(orig_lines)
    tampered[2] = orjson.dumps(rec2).decode("utf-8")
    shard_file.write_text("\n".join(tampered) + "\n", encoding="utf-8")
    assert not verify_chain(audit_dir).ok

    # 2. Delete middle record
    shard_file.write_text("\n".join(orig_lines[:2] + orig_lines[3:]) + "\n", encoding="utf-8")
    assert not verify_chain(audit_dir).ok

    # 3. Delete tail record
    shard_file.write_text("\n".join(orig_lines[:-1]) + "\n", encoding="utf-8")
    assert not verify_chain(audit_dir).ok

    # 4. Reorder two records
    reordered = [orig_lines[0], orig_lines[2], orig_lines[1], orig_lines[3], orig_lines[4]]
    shard_file.write_text("\n".join(reordered) + "\n", encoding="utf-8")
    assert not verify_chain(audit_dir).ok

    # 5. Insert duplicate/extra record
    inserted = orig_lines[:2] + [orig_lines[1]] + orig_lines[2:]
    shard_file.write_text("\n".join(inserted) + "\n", encoding="utf-8")
    assert not verify_chain(audit_dir).ok
