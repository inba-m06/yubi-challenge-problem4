# Architecture Decision Records (ADRs)

## ADR-001: Transient In-Memory PII Inspection vs Persistent Redaction
- **Decision**: Run `R07` checksum detection (`Verhoeff`, `Luhn`, `PAN`, `OTP`) on transient in-memory `CallRecord` objects, immediately scrub `Violation.evidence_span`, and run `redact_call()` before any external egress (LLM judge) or disk write (`verdicts`, `audit`, `dlq`, `review_queue`).
- **Rationale**: Running irreversible redaction *before* `R07` would destroy raw digits needed to verify Verhoeff/Luhn checksums, causing false negatives or false positives on benign 12/16-digit IDs. Separating transient RAM checks from persistence preserves both exact checksum validation and Invariant I5 (zero raw PII on disk).
- **Reversibility**: Easy; contained at pipeline boundary (`pipeline/runner.py`).

## ADR-002: Deterministic Pre-Pass for Cross-Call Rate Limits (R13)
- **Decision**: Compute `(customer_id_hash, local_date)` daily attempt rankings deterministically across deduplicated calls sorted by `(start_time_utc, call_id)` before sharding calls by `blake2b(call_id) % N` to parallel workers.
- **Rationale**: Sharding by `call_id` routes calls for the same customer to different worker processes, which would make cross-call state non-deterministic under parallel execution or shuffled input. Pre-computing deterministic ranks keeps rule functions pure `(call, params) -> list[Violation]` and guarantees Invariant I3 regardless of worker count.

## ADR-003: Per-Shard Hash-Chained JSONL + Manifest Merkle Roots vs Database
- **Decision**: Use append-only per-shard JSONL ledgers (`SHA-256(prev_hash || canonical_json(record))`) plus periodic Merkle roots in `manifest.json`, with one dedicated writer per shard.
- **Rationale**: Eliminates cross-worker write lock contention and provides cryptographic tamper detection against edits, insertions, deletions (including tail truncation via manifest counts/roots), and reordering without external DB dependencies.

## ADR-004: Factory-Built RuleRegistry (Zero Global Mutable Runtime State)
- **Decision**: Register built-in rules via lightweight `@register_rule` descriptors collected into an immutable template map and copied into a fresh `RuleRegistry` per pipeline run/worker.
- **Rationale**: Enables adding a new rule in < 20 lines while preventing cross-test or cross-worker mutation bugs.

## ADR-005: Clause-Bounded Indic SOV Negation & Quote Stripping
- **Decision**: Scope negation checks to 10 tokens pre-match (resetting at contrast/new-subject clauses such as `but` or `or we will`) plus 3 tokens post-match strictly for Indic SOV negations (`नहीं`, `nahi`, `மாட்டோம்`), using whitespace/punctuation tokenization.
- **Rationale**: Avoids Python `\w` splitting Devanagari/Tamil combining marks and eliminates false positives on Indic hard negatives without causing false negatives on coordinated threats.

## ADR-006: Concurrent Producer-Consumer Ingestion & Buffered Shard Handles
- **Decision**: Run `ingest_lines()` on a dedicated producer thread draining concurrently into `BoundedCallQueue`, and keep per-shard file handles open inside `run_shard_worker`.
- **Rationale**: Prevents single-thread deadlock when `N > max_queue_size` and eliminates per-record OS open/close overhead during 100k-call runs.
