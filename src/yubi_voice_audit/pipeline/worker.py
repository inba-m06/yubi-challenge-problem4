"""Picklable shard worker execution and crash-retry supervision."""

from __future__ import annotations

import multiprocessing
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import orjson

from yubi_voice_audit.audit.ledger import AuditShardWriter, ShardSummary
from yubi_voice_audit.judge.heuristic import DeterministicHeuristicJudge
from yubi_voice_audit.judge.llm import LLMJudge
from yubi_voice_audit.rules.registry import RuleRegistry
from yubi_voice_audit.schemas import CallRecord
from yubi_voice_audit.verdict.aggregator import aggregate_verdict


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


def run_shard_with_retry(
    task: ShardTask,
    use_subprocess: bool,
    max_retries: int = 2,
    crash_once_shards: set[int] | None = None,
) -> ShardWorkerResult:
    """Execute a shard task with retry recovery from committed shard ledger state."""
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
