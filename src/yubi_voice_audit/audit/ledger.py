"""Append-only, tamper-evident hash-chained JSONL audit log with Merkle roots."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import orjson

from yubi_voice_audit.redact.scrubber import contains_raw_pii
from yubi_voice_audit.schemas import Verdict

GENESIS_HASH = "0" * 64


def canonical_json(payload: Any) -> bytes:
    """Serialize payload into deterministic canonical UTF-8 JSON bytes."""
    return orjson.dumps(payload, option=orjson.OPT_SORT_KEYS)


def compute_entry_hash(prev_hash: str, record_body: dict[str, Any]) -> str:
    """Compute SHA-256(prev_hash || canonical_json(record_body))."""
    return hashlib.sha256(prev_hash.encode("ascii") + canonical_json(record_body)).hexdigest()


def compute_merkle_root(hashes: Sequence[str]) -> str:
    """Compute binary SHA-256 Merkle root over hex leaf hashes."""
    if not hashes:
        return hashlib.sha256(b"").hexdigest()
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            combined = (level[i] + "|" + level[i + 1]).encode("ascii")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


@dataclass(frozen=True)
class ShardSummary:
    """Summary metadata for a single shard ledger."""

    shard_id: int
    count: int
    head_hash: str
    tail_hash: str
    merkle_root: str
    periodic_roots: tuple[str, ...]


@dataclass(frozen=True)
class AuditVerificationResult:
    """Result of full cryptographic hash-chain and manifest verification."""

    ok: bool
    total_records: int
    shard_count: int
    global_merkle_root: str
    errors: tuple[str, ...]


class AuditShardWriter:
    """Single-writer append-only hash-chained ledger for one shard."""

    def __init__(
        self,
        audit_dir: Path,
        shard_id: int,
        merkle_block_size: int = 100,
        persistent_handle: bool = False,
    ) -> None:
        self.audit_dir = audit_dir
        self.shard_id = shard_id
        self.merkle_block_size = merkle_block_size
        self.path = audit_dir / f"audit_shard_{shard_id:02d}.jsonl"
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._head_hash = GENESIS_HASH
        self._leaf_hashes: list[str] = []
        self._seen_keys: set[tuple[str, str]] = set()
        self._load_existing()
        self._fh = self.path.open("ab", buffering=65536) if persistent_handle else None

    def _load_existing(self) -> None:
        if not self.path.exists():
            return
        with self.path.open("rb") as fh:
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                entry = orjson.loads(line)
                self._seq = int(entry["seq"]) + 1
                self._prev_hash = str(entry["hash"])
                if self._seq == 1:
                    self._head_hash = self._prev_hash
                self._leaf_hashes.append(self._prev_hash)
                self._seen_keys.add((str(entry["call_id"]), str(entry["rules_hash"])))

    def close(self) -> None:
        """Flush and close the underlying shard file handle if held open."""
        if self._fh is not None and not self._fh.closed:
            self._fh.flush()
            self._fh.close()

    @property
    def seen_call_ids(self) -> set[str]:
        """Set of call_ids already committed in this shard."""
        return {cid for cid, _ in self._seen_keys}

    def append_verdict(self, verdict: Verdict) -> bool:
        """Append verdict if (call_id, rules_hash) is not already recorded; return True if written."""
        key = (verdict.call_id, verdict.rules_hash)
        if key in self._seen_keys:
            return False

        body: dict[str, Any] = {
            "seq": self._seq,
            "shard_id": self.shard_id,
            "call_id": verdict.call_id,
            "rules_hash": verdict.rules_hash,
            "verdict": verdict.model_dump(),
            "prev_hash": self._prev_hash,
        }
        if verdict.judge_decision is not None:
            body["judge_log"] = verdict.judge_decision.model_dump()

        entry_hash = compute_entry_hash(self._prev_hash, body)
        record = {**body, "hash": entry_hash}
        line_bytes = canonical_json(record)
        if contains_raw_pii(line_bytes.decode("utf-8")):
            raise ValueError(f"Refusing to persist unredacted PII for call_id={verdict.call_id}")

        if self._fh is not None:
            self._fh.write(line_bytes + b"\n")
        else:
            with self.path.open("ab") as fh:
                fh.write(line_bytes + b"\n")

        if self._seq == 0:
            self._head_hash = entry_hash
        self._seq += 1
        self._prev_hash = entry_hash
        self._leaf_hashes.append(entry_hash)
        self._seen_keys.add(key)
        return True

    def summary(self) -> ShardSummary:
        """Flush buffered writes and compute Merkle roots and tail metadata for this shard."""
        if self._fh is not None and not self._fh.closed:
            self._fh.flush()
        periodic = tuple(
            compute_merkle_root(self._leaf_hashes[i : i + self.merkle_block_size])
            for i in range(0, len(self._leaf_hashes), self.merkle_block_size)
        )
        return ShardSummary(
            shard_id=self.shard_id,
            count=self._seq,
            head_hash=self._head_hash,
            tail_hash=self._prev_hash,
            merkle_root=compute_merkle_root(self._leaf_hashes),
            periodic_roots=periodic,
        )


def write_manifest(
    audit_dir: Path,
    summaries: Sequence[ShardSummary],
    merkle_block_size: int = 100,
) -> dict[str, Any]:
    """Write audit manifest containing per-shard summaries and global Merkle root."""
    ordered = sorted(summaries, key=lambda s: s.shard_id)
    global_root = compute_merkle_root([s.merkle_root for s in ordered])
    manifest = {
        "version": "1.0",
        "merkle_block_size": merkle_block_size,
        "total_records": sum(s.count for s in ordered),
        "global_merkle_root": global_root,
        "shards": [
            {
                "shard_id": s.shard_id,
                "file": f"audit_shard_{s.shard_id:02d}.jsonl",
                "count": s.count,
                "head_hash": s.head_hash,
                "tail_hash": s.tail_hash,
                "merkle_root": s.merkle_root,
                "periodic_roots": list(s.periodic_roots),
            }
            for s in ordered
        ],
    }
    (audit_dir / "manifest.json").write_bytes(orjson.dumps(manifest, option=orjson.OPT_INDENT_2 | orjson.OPT_SORT_KEYS))
    return manifest


def verify_chain(audit_dir: Path) -> AuditVerificationResult:
    """Verify every shard hash chain and manifest Merkle root against tampering/loss/reordering."""
    errors: list[str] = []
    manifest_path = audit_dir / "manifest.json"
    if not manifest_path.exists():
        return AuditVerificationResult(False, 0, 0, "", ("Missing manifest.json",))

    try:
        manifest = orjson.loads(manifest_path.read_bytes())
    except orjson.JSONDecodeError as exc:
        return AuditVerificationResult(False, 0, 0, "", (f"Corrupt manifest.json: {exc}",))

    block_size = int(manifest.get("merkle_block_size", 100))
    shard_entries = manifest.get("shards", [])
    expected_files = {str(s["file"]) for s in shard_entries}
    actual_files = {p.name for p in audit_dir.glob("audit_shard_*.jsonl")}
    for extra in sorted(actual_files - expected_files):
        errors.append(f"Unexpected shard file not in manifest: {extra}")

    total_records = 0
    shard_roots: list[str] = []

    for shard_meta in shard_entries:
        shard_id = int(shard_meta["shard_id"])
        shard_file = audit_dir / str(shard_meta["file"])
        if not shard_file.exists():
            errors.append(f"Missing shard file {shard_file.name}")
            continue

        prev_hash = GENESIS_HASH
        seq = 0
        leaves: list[str] = []
        with shard_file.open("rb") as fh:
            for line_no, raw in enumerate(fh, start=1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    entry = orjson.loads(line)
                except orjson.JSONDecodeError as exc:
                    errors.append(f"{shard_file.name}:{line_no}: invalid JSON ({exc})")
                    break
                if entry.get("seq") != seq:
                    errors.append(f"{shard_file.name}:{line_no}: expected seq={seq}, got {entry.get('seq')}")
                if entry.get("shard_id") != shard_id:
                    errors.append(f"{shard_file.name}:{line_no}: shard_id mismatch")
                if entry.get("prev_hash") != prev_hash:
                    errors.append(f"{shard_file.name}:{line_no}: prev_hash mismatch (broken chain)")

                stored_hash = entry.get("hash")
                body = {k: v for k, v in entry.items() if k != "hash"}
                expected_hash = compute_entry_hash(prev_hash, body)
                if stored_hash != expected_hash:
                    errors.append(f"{shard_file.name}:{line_no}: hash mismatch (record tampered)")

                prev_hash = str(stored_hash)
                leaves.append(prev_hash)
                seq += 1

        if seq != int(shard_meta["count"]):
            errors.append(f"{shard_file.name}: record count {seq} != manifest {shard_meta['count']}")
        if prev_hash != shard_meta["tail_hash"]:
            errors.append(f"{shard_file.name}: tail_hash mismatch (truncation/edit)")
        shard_root = compute_merkle_root(leaves)
        if shard_root != shard_meta["merkle_root"]:
            errors.append(f"{shard_file.name}: merkle_root mismatch")
        periodic = [compute_merkle_root(leaves[i : i + block_size]) for i in range(0, len(leaves), block_size)]
        if periodic != shard_meta.get("periodic_roots", []):
            errors.append(f"{shard_file.name}: periodic Merkle roots mismatch")

        total_records += seq
        shard_roots.append(shard_root)

    if total_records != int(manifest.get("total_records", -1)):
        errors.append("manifest total_records mismatch")
    global_root = compute_merkle_root(shard_roots)
    if global_root != manifest.get("global_merkle_root"):
        errors.append("global_merkle_root mismatch")

    return AuditVerificationResult(
        ok=not errors,
        total_records=total_records,
        shard_count=len(shard_entries),
        global_merkle_root=global_root,
        errors=tuple(errors),
    )
