"""Sharded parallel execution pipeline with deterministic cross-call ranking and crash recovery."""

from __future__ import annotations

import hashlib
import multiprocessing
import os
import signal
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

import orjson

from yubi_voice_audit.audit.ledger import ShardSummary, write_manifest
from yubi_voice_audit.ingest.stream import (
    BoundedCallQueue,
    DeadLetterQueue,
    IngestStats,
    ingest_lines,
    iter_jsonl_lines,
)
from yubi_voice_audit.pipeline.worker import (
    ShardTask,
    run_shard_with_retry,
    run_shard_worker,
)
from yubi_voice_audit.rules.registry import RuleRegistry
from yubi_voice_audit.schemas import CallRecord, Verdict


def stable_shard(call_id: str, num_shards: int) -> int:
    """Assign deterministic shard index independent of PYTHONHASHSEED."""
    digest = hashlib.blake2b(call_id.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big") % max(1, num_shards)


def compute_daily_attempt_ranks(calls: Sequence[CallRecord]) -> dict[str, int]:
    """Compute deterministic 1-based daily attempt rank per (customer_id_hash, date)."""
    grouped: dict[tuple[str, str], list[CallRecord]] = defaultdict(list)
    for call in calls:
        grouped[(call.customer_id_hash, call.local_start_time[:10])].append(call)

    ranks: dict[str, int] = {}
    for group in grouped.values():
        group.sort(key=lambda c: (c.local_start_time, c.call_id))
        for idx, call in enumerate(group, start=1):
            ranks[call.call_id] = idx
    return ranks


@dataclass(frozen=True)
class PipelineResult:
    """End-to-end pipeline execution outputs and timings."""

    verdicts: tuple[Verdict, ...]
    latencies_ms: tuple[float, ...]
    elapsed_seconds: float
    ingest_accepted: int
    ingest_duplicates: int
    ingest_dead_lettered: int
    max_queue_depth: int
    rules_hash: str
    audit_dir: Path
    verdicts_path: Path


def _drain_stream_concurrently(
    calls_path: Path,
    queue: BoundedCallQueue,
    dlq: DeadLetterQueue,
    shutdown_flag: list[bool],
) -> tuple[list[CallRecord], IngestStats]:
    stats_box: list[IngestStats] = []
    err_box: list[BaseException] = []

    def _produce() -> None:
        try:
            stats_box.append(ingest_lines(iter_jsonl_lines(calls_path), queue=queue, dlq=dlq))
        except BaseException as exc:  # noqa: BLE001
            err_box.append(exc)
        finally:
            queue.close()

    producer = threading.Thread(target=_produce, daemon=True)
    producer.start()
    calls: list[CallRecord] = []
    while not shutdown_flag[0]:
        item = queue.get(timeout=0.1)
        if item is None:
            if queue.is_closed and len(queue) == 0:
                break
            continue
        calls.append(item)
    if shutdown_flag[0]:
        queue.close()
    producer.join()
    if err_box:
        raise err_box[0]
    return calls, stats_box[0]


def run_pipeline(
    calls_path: Path,
    out_dir: Path,
    *,
    workers: int | None = None,
    policy_path: Path | None = None,
    max_queue_size: int = 4096,
    use_llm_judge: bool = False,
    crash_once_shards: set[int] | None = None,
    force_multiprocess: bool = False,
) -> PipelineResult:
    """Execute ingestion, bounded queue, sharded workers, audit ledger, and deterministic merge."""
    t_start = time.perf_counter()
    out_dir.mkdir(parents=True, exist_ok=True)
    audit_dir = out_dir / "audit"
    verdicts_dir = out_dir / "shards"
    dlq = DeadLetterQueue(path=out_dir / "dlq.jsonl")
    queue = BoundedCallQueue(max_size=max(max_queue_size, 1))

    shutdown_flag = [False]
    prev_handler = None
    try:
        def _on_sig(signum: int, frame: object) -> None:
            shutdown_flag[0] = True

        prev_handler = signal.signal(signal.SIGINT, _on_sig)
    except ValueError:
        prev_handler = None

    try:
        calls, ingest_stats = _drain_stream_concurrently(calls_path, queue, dlq, shutdown_flag)
        ranks = compute_daily_attempt_ranks(calls)
        num_workers = workers if workers is not None else min(4, max(1, os.cpu_count() or 1))
        sharded: dict[int, list[tuple[CallRecord, int]]] = {s: [] for s in range(num_workers)}
        for call in calls:
            sharded[stable_shard(call.call_id, num_workers)].append((call, ranks[call.call_id]))

        use_mp = force_multiprocess or (num_workers > 1 and len(calls) >= 200)
        tasks = [
            ShardTask(
                shard_id=sid,
                items=tuple(items),
                policy_path=str(policy_path) if policy_path else None,
                audit_dir=str(audit_dir),
                verdicts_dir=str(verdicts_dir),
                use_llm_judge=use_llm_judge,
            )
            for sid, items in sorted(sharded.items())
        ]

        summaries: list[ShardSummary] = []
        all_latencies: list[float] = []
        if use_mp and not crash_once_shards:
            ctx = multiprocessing.get_context("spawn")
            with ctx.Pool(processes=num_workers) as pool:
                results = pool.map(run_shard_worker, tasks)
            for res in results:
                summaries.append(res.summary)
                all_latencies.extend(res.latencies_ms)
        else:
            for task in tasks:
                res = run_shard_with_retry(
                    task, use_subprocess=use_mp, crash_once_shards=crash_once_shards
                )
                summaries.append(res.summary)
                all_latencies.extend(res.latencies_ms)

        write_manifest(audit_dir, summaries)

        merged_by_id: dict[str, Verdict] = {}
        for shard_file in sorted(verdicts_dir.glob("verdicts_shard_*.jsonl")):
            for raw in shard_file.read_bytes().splitlines():
                if raw.strip():
                    v = Verdict.model_validate(orjson.loads(raw))
                    merged_by_id[v.call_id] = v

        ordered_verdicts = tuple(merged_by_id[cid] for cid in sorted(merged_by_id))
        verdicts_path = out_dir / "verdicts.jsonl"
        with verdicts_path.open("wb") as vf:
            for v in ordered_verdicts:
                vf.write(orjson.dumps(v.model_dump()) + b"\n")

        rules_hash = (
            ordered_verdicts[0].rules_hash
            if ordered_verdicts
            else RuleRegistry.from_yaml(policy_path).rules_hash
        )
        return PipelineResult(
            verdicts=ordered_verdicts,
            latencies_ms=tuple(all_latencies),
            elapsed_seconds=round(time.perf_counter() - t_start, 4),
            ingest_accepted=ingest_stats.accepted,
            ingest_duplicates=ingest_stats.duplicates,
            ingest_dead_lettered=ingest_stats.dead_lettered,
            max_queue_depth=queue.max_observed_depth,
            rules_hash=rules_hash,
            audit_dir=audit_dir,
            verdicts_path=verdicts_path,
        )
    finally:
        if prev_handler is not None:
            signal.signal(signal.SIGINT, prev_handler)
