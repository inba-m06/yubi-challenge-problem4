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

from yubi_voice_audit.audit.ledger import AuditShardWriter, ShardSummary, write_manifest
from yubi_voice_audit.ingest.stream import (
    BoundedCallQueue,
    DeadLetterQueue,
    IngestStats,
    ingest_lines,
    iter_jsonl_lines,
)
from yubi_voice_audit.judge.heuristic import DeterministicHeuristicJudge
from yubi_voice_audit.judge.llm import LLMJudge
from yubi_voice_audit.rules.registry import RuleRegistry
from yubi_voice_audit.schemas import CallRecord, Verdict
from yubi_voice_audit.verdict.aggregator import aggregate_verdict


def stable_shard(call_id: str, num_shards: int) -> int:
    """Assign deterministic shard index independent of PYTHONHASHSEED."""
    digest = hashlib.blake2b(call_id.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big") % max(1, num_shards)


def compute_daily_attempt_ranks(calls: Sequence[CallRecord]) -> dict[str, int]:
    """Compute deterministic 1-based daily attempt rank per (customer_id_hash, date)."""
    grouped: dict[tuple[str, str], list[CallRecord]] = defaultdict(list)
    for call in calls:
        day_key = call.local_start_time[:10]
        grouped[(call.customer_id_hash, day_key)].append(call)

    ranks: dict[str, int] = {}
    for group in grouped.values():
        group.sort(key=lambda c: (c.local_start_time, c.call_id))
        for idx, call in enumerate(group, start=1):
            ranks[call.call_id] = idx
    return ranks


@dataclass(frozen=True)
class ShardTask:
    """Picklable work bundle for one shard worker."""

    shard_id: int
    items: tuple[tuple[CallRecord, int], ...]
    policy_path: Optional[str]
    audit_dir: str
    verdicts_dir: str
    use_llm_judge: bool
    crash_after_n: Optional[int] = None


@dataclass(frozen=True)
class ShardWorkerResult:
    """Outputs returned by a shard worker."""

    shard_id: int
    summary: ShardSummary
    latencies_ms: tuple[float, ...]
    processed_count: int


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


def run_shard_worker(task: ShardTask) -> ShardWorkerResult:
    """Process all calls assigned to one shard using an exclusive single writer."""
    policy = Path(task.policy_path) if task.policy_path else None
    registry = RuleRegistry.from_yaml(policy)
    judge = LLMJudge() if task.use_llm_judge else DeterministicHeuristicJudge()
    audit_writer = AuditShardWriter(
        Path(task.audit_dir), shard_id=task.shard_id, persistent_handle=True
    )
    verdicts_file = Path(task.verdicts_dir) / f"verdicts_shard_{task.shard_id:02d}.jsonl"
    verdicts_file.parent.mkdir(parents=True, exist_ok=True)

    already_seen = audit_writer.seen_call_ids
    latencies: list[float] = []
    processed = 0

    try:
        with verdicts_file.open("ab") as vf:
            for call, attempt_rank in task.items:
                if call.call_id in already_seen:
                    continue
                t0 = time.perf_counter()
                hits, errors = registry.evaluate(
                    call, runtime_context={"R13": {"daily_attempt_index": attempt_rank}}
                )
                verdict = aggregate_verdict(call, hits, errors, registry.rules_hash, judge=judge)
                if audit_writer.append_verdict(verdict):
                    vf.write(orjson.dumps(verdict.model_dump()) + b"\n")
                latencies.append((time.perf_counter() - t0) * 1000.0)
                processed += 1
                if task.crash_after_n is not None and processed >= task.crash_after_n:
                    raise RuntimeError(
                        f"Simulated worker crash on shard {task.shard_id} after {processed}"
                    )
        summary = audit_writer.summary()
    finally:
        audit_writer.close()

    return ShardWorkerResult(
        shard_id=task.shard_id,
        summary=summary,
        latencies_ms=tuple(latencies),
        processed_count=processed,
    )


def _process_entry(task: ShardTask, out_q: object) -> None:
    try:
        res = run_shard_worker(task)
        out_q.put(("ok", res))  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        out_q.put(("err", f"{type(exc).__name__}: {exc}"))  # type: ignore[attr-defined]


def _run_shard_with_retry(
    task: ShardTask,
    use_subprocess: bool,
    max_retries: int = 2,
    crash_once_shards: set[int] | None = None,
) -> ShardWorkerResult:
    attempt = 0
    while True:
        cur_task = task
        if crash_once_shards and task.shard_id in crash_once_shards and attempt == 0:
            cur_task = ShardTask(
                shard_id=task.shard_id,
                items=task.items,
                policy_path=task.policy_path,
                audit_dir=task.audit_dir,
                verdicts_dir=task.verdicts_dir,
                use_llm_judge=task.use_llm_judge,
                crash_after_n=max(1, len(task.items) // 2),
            )
        try:
            if not use_subprocess:
                return run_shard_worker(cur_task)
            ctx = multiprocessing.get_context("spawn")
            q = ctx.Queue(maxsize=1)
            proc = ctx.Process(target=_process_entry, args=(cur_task, q))
            proc.start()
            proc.join()
            if proc.exitcode != 0 or q.empty():
                raise RuntimeError(f"Shard {task.shard_id} exited with code {proc.exitcode}")
            tag, payload = q.get_nowait()
            if tag == "err":
                raise RuntimeError(payload)
            return payload
        except Exception:
            if attempt >= max_retries:
                raise
            attempt += 1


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

    # Install graceful shutdown awareness if running on main thread
    shutdown_requested = False
    prev_handler = None
    try:
        def _on_sig(signum: int, frame: object) -> None:
            nonlocal shutdown_requested
            shutdown_requested = True

        prev_handler = signal.signal(signal.SIGINT, _on_sig)
    except ValueError:
        prev_handler = None

    try:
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
        while not shutdown_requested:
            item = queue.get(timeout=0.1)
            if item is None:
                if queue.is_closed and len(queue) == 0:
                    break
                continue
            calls.append(item)
        if shutdown_requested:
            queue.close()
        producer.join()
        if err_box:
            raise err_box[0]
        ingest_stats = stats_box[0]

        ranks = compute_daily_attempt_ranks(calls)
        num_workers = workers if workers is not None else min(4, max(1, os.cpu_count() or 1))
        sharded: dict[int, list[tuple[CallRecord, int]]] = {s: [] for s in range(num_workers)}
        for call in calls:
            sid = stable_shard(call.call_id, num_workers)
            sharded[sid].append((call, ranks[call.call_id]))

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
                res = _run_shard_with_retry(
                    task,
                    use_subprocess=use_mp,
                    crash_once_shards=crash_once_shards,
                )
                summaries.append(res.summary)
                all_latencies.extend(res.latencies_ms)

        write_manifest(audit_dir, summaries)

        # Deterministic merge across shards sorted by call_id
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
