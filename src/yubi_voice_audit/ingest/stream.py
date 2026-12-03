"""Bounded queue ingestion, schema validation, deduplication, and redacted DLQ."""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

import orjson
from pydantic import ValidationError

from yubi_voice_audit.redact.scrubber import redact_text
from yubi_voice_audit.schemas import CallRecord, DeadLetterRecord


class QueueClosedError(RuntimeError):
    """Raised when attempting to push to a closed BoundedCallQueue."""


class BoundedCallQueue:
    """Thread-safe bounded FIFO queue enforcing memory bounds via backpressure."""

    def __init__(self, max_size: int) -> None:
        if max_size <= 0:
            raise ValueError("max_size must be positive")
        self._max_size = max_size
        self._buf: deque[CallRecord] = deque()
        self._closed = False
        self._lock = threading.Lock()
        self._not_full = threading.Condition(self._lock)
        self._not_empty = threading.Condition(self._lock)
        self.max_observed_depth = 0
        self.backpressure_waits = 0

    @property
    def max_size(self) -> int:
        """Configured maximum queue capacity."""
        return self._max_size

    @property
    def is_closed(self) -> bool:
        """Return True once the queue has been closed by the producer."""
        with self._lock:
            return self._closed

    def __len__(self) -> int:
        with self._lock:
            return len(self._buf)

    def put(self, item: CallRecord, timeout: Optional[float] = None) -> bool:
        """Enqueue a CallRecord, blocking when full until space opens or timeout expires."""
        with self._not_full:
            while len(self._buf) >= self._max_size and not self._closed:
                self.backpressure_waits += 1
                if not self._not_full.wait(timeout=timeout):
                    return False
            if self._closed:
                raise QueueClosedError("cannot put into closed queue")
            self._buf.append(item)
            depth = len(self._buf)
            if depth > self.max_observed_depth:
                self.max_observed_depth = depth
            self._not_empty.notify()
            return True

    def get(self, timeout: Optional[float] = None) -> Optional[CallRecord]:
        """Pop the next CallRecord, or return None when closed and empty or timed out."""
        with self._not_empty:
            while not self._buf and not self._closed:
                if not self._not_empty.wait(timeout=timeout):
                    return None
            if not self._buf and self._closed:
                return None
            item = self._buf.popleft()
            self._not_full.notify()
            return item

    def close(self) -> None:
        """Signal no further items will be enqueued and wake waiting threads."""
        with self._lock:
            self._closed = True
            self._not_empty.notify_all()
            self._not_full.notify_all()


class DeadLetterQueue:
    """Persists redacted malformed input records so nothing is silently dropped."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = path
        self._records: list[DeadLetterRecord] = []
        self._lock = threading.Lock()

    @property
    def records(self) -> tuple[DeadLetterRecord, ...]:
        """Return an immutable snapshot of dead-letter entries."""
        with self._lock:
            return tuple(self._records)

    def push(self, line_number: int, error: str, raw_line: str) -> DeadLetterRecord:
        """Redact both error text and raw payload before recording malformed input entry."""
        safe_preview = redact_text(raw_line.strip())[:500]
        safe_error = redact_text(error.strip())[:500]
        entry = DeadLetterRecord(line_number=line_number, error=safe_error, raw_preview=safe_preview)
        with self._lock:
            self._records.append(entry)
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("ab") as fh:
                    fh.write(orjson.dumps(entry.model_dump()) + b"\n")
        return entry


@dataclass(frozen=True)
class IngestStats:
    """Summary counters produced by stream ingestion."""

    total_lines: int
    accepted: int
    duplicates: int
    dead_lettered: int


def ingest_lines(
    lines: Iterable[str],
    queue: BoundedCallQueue,
    dlq: DeadLetterQueue,
    seen_ids: Optional[set[str]] = None,
) -> IngestStats:
    """Validate, deduplicate, and enqueue JSONL call lines into a bounded queue."""
    dedupe = seen_ids if seen_ids is not None else set()
    total = accepted = duplicates = dead_lettered = 0

    for line_no, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        total += 1
        try:
            payload = orjson.loads(stripped)
            if not isinstance(payload, dict):
                raise ValueError("JSON record must be an object")
            record = CallRecord.model_validate(payload)
        except ValidationError as exc:
            summary = "; ".join(
                f"{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in exc.errors()[:5]
            )
            dlq.push(line_number=line_no, error=summary, raw_line=stripped)
            dead_lettered += 1
            continue
        except (orjson.JSONDecodeError, ValueError, TypeError) as exc:
            dlq.push(line_number=line_no, error=str(exc), raw_line=stripped)
            dead_lettered += 1
            continue

        if record.call_id in dedupe:
            duplicates += 1
            continue
        dedupe.add(record.call_id)
        queue.put(record)
        accepted += 1

    return IngestStats(
        total_lines=total,
        accepted=accepted,
        duplicates=duplicates,
        dead_lettered=dead_lettered,
    )


def iter_jsonl_lines(path: Path) -> Iterator[str]:
    """Stream lines from a UTF-8 JSONL file."""
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            yield line
