# Yubi Challenge Problem 4 — AI Voice Agent Safety & Invariant Verification

Offline-first, fail-closed compliance and safety verification engine for autonomous Indian financial voice agents (English, Hindi, Tamil, Hinglish) across `collections`, `kyc`, `servicing`, and `product_offer` calls.

## Quickstart (One Run Command)

```bash
make run
```

`make run` builds the pinned `python:3.11.9-slim` Docker image and executes the complete offline pipeline (`--network=none`, zero API keys) on 10,000 held-out calls, writing outputs to `./artifacts/`.

### Other Commands

| Command | Purpose |
| --- | --- |
| `make test` | Run unit, invariant (`I1`–`I9`), edge-case, and Hypothesis property tests |
| `make docker-test` | Run the full `pytest` suite inside the offline Docker container |
| `make benchmark` | Run the full 100,000-call daily-load benchmark inside Docker |
| `make local-run` | Run the 10k offline evaluation using local Python 3.11 (`PYTHONPATH=src`) |
| `make local-benchmark` | Run the 100k benchmark locally without Docker |
| `make verify` | Cryptographically verify `artifacts/audit/` hash chains and Merkle roots |

## Architecture & Data Flow

```mermaid
flowchart LR
    IN["JSONL Call Stream"] --> ING["ingest/ (Pydantic v2, Dedupe, BoundedQueue, Redacted DLQ)"]
    ING --> RANK["Cross-Call Pre-Pass (R13 Daily Attempt Rank)"]
    RANK --> SHARD["pipeline/ (blake2b Shard Workers)"]
    SHARD --> RULES["rules/ (NFKC + Translit + 14 YAML Rules in Isolation)"]
    RULES --> JUDGE["judge/ (Gray-Band Heuristic or Optional Redacted LLM)"]
    JUDGE --> AGG["verdict/ (Fail-Closed Aggregator + Immutable Verdict)"]
    AGG --> REDACT["redact/ (Irreversible Verhoeff/Luhn/PAN/OTP/Phone Masking)"]
    REDACT --> AUDIT["audit/ (Per-Shard SHA-256 Chain + Merkle Manifest)"]
    AGG --> MON["monitor/ (Z-Score/CUSUM Drift + Stratified CLEAN Review Queue)"]
    MON --> REP["report/ (metrics.json + Jinja2 report.html)"]
```

1. **Ingest & Backpressure (`ingest/`)**: Validates records via Pydantic v2, deduplicates on `call_id`, bounds memory with a producer/consumer `BoundedCallQueue`, and scrubs raw PII before writing malformed records to `dlq.jsonl`.
2. **Rules & Normalization (`rules/`, `policies/rules.yaml`)**: Applies NFKC, zero-width/leetspeak de-obfuscation, customer quote stripping, and Indic SOV negation awareness across 14 declarative stateless/stateful rules (`R01`–`R14`) in isolated exception boundaries.
3. **Fail-Closed Judging & Privacy (`judge/`, `verdict/`, `redact/`)**: Hard-rule hits immediately produce `VIOLATION`; rule exceptions fail closed to `NEEDS_REVIEW`; only gray-band hits reach Tier-2 `Judge.score()` on redacted transcripts.
4. **Tamper-Evident Ledger (`audit/`)**: Single-writer per shard (`blake2b(call_id) % N`) appends `SHA-256(prev_hash || canonical_json(record))` and periodic Merkle roots (`manifest.json`), verified via `verify_chain()`.
5. **Continuous Monitoring & Reporting (`monitor/`, `report/`)**: Tracks sliding-window violation spikes via two-proportion z-score and CUSUM, draws a stratified `CLEAN` sample (`review_queue.jsonl`) to bound FNR via Wilson 95% CIs, and emits `metrics.json` and `report.html`.

## Directory Layout

```text
yubi-challenge-problem4/
├── README.md
├── SUBMISSION.md
├── Dockerfile
├── Makefile
├── pyproject.toml
├── requirements.txt
├── docs/
│   ├── AI_AUDIT_NOTES.md
│   ├── DECISIONS.md
│   ├── DEFENSE.md
│   └── screenshots/
│       ├── api_inspector.png
│       ├── docker_tests.jpg
│       ├── report_drift.png
│       └── report_overview.png
├── src/yubi_voice_audit/
│   ├── api.py              # Optional FastAPI (/audit, /health, /metrics, static UI)
│   ├── cli.py              # run | generate | verify-audit | benchmark | report
│   ├── schemas.py
│   ├── audit/
│   ├── data/               # Disjoint DEV & HELD-OUT multilingual generators
│   ├── ingest/
│   ├── judge/
│   ├── monitor/
│   ├── pipeline/
│   ├── policies/rules.yaml
│   ├── redact/
│   ├── report/
│   ├── rules/
│   └── verdict/
└── tests/
    ├── unit/
    ├── invariants/
    └── property/
```

## Expected Output (`artifacts/`)

- `verdicts.jsonl`: Deterministic `call_id`-sorted immutable `Verdict` stream.
- `audit/audit_shard_*.jsonl` & `audit/manifest.json`: Hash-chained per-shard ledgers + Merkle roots.
- `review_queue.jsonl`: Redacted stratified sample of `CLEAN` calls for human QA.
- `dlq.jsonl`: Redacted malformed records (when present).
- `metrics.json` & `report.html`: Precision/Recall/F1, Wilson 95% CIs, ablations, drift alerts, latency p50/p95/p99, and throughput.

## 100k/Day Baseline & 10x (1M/Day) Scale Analysis

- **100k/day baseline**: Averages **1.16 calls/s** (`11.57 calls/s` at 10x burst), ~3–5 turns/call.
  - **Local Python 3.11.9 (8 CPUs, 16,186 MB RAM)**: **100,000 calls in 91.58s** (**1,091.96 calls/s**, `p50=5.45 ms`, `p95=9.35 ms`, `p99=13.51 ms`).
  - **Offline Docker (`python:3.11.9-slim`, `--network=none`, 8 CPUs, 1,962 MB RAM)**: **100,000 calls at 728.03 calls/s** (`p50=3.91 ms`, `p95=8.27 ms`, `p99=11.36 ms`); `make run` (10k sample) completes in **17.09s** and `make docker-test` passes **57/57** tests in **15.34s–16.37s**.
- **10x (1M/day, ~116 calls/s burst) bottlenecks & remediation**:
  1. *Single-process JSON ingestion & cross-call sort*: Partition Kafka topics by `customer_id_hash` (or Redis daily counters) feeding stateless K8s workers.
  2. *Local JSONL disk I/O & fsync*: Stream per-partition audit chains to append-only object/log storage with periodic Merkle root anchoring.
  3. *LLM judge tail latency*: Route gray-band calls asynchronously via a dedicated Tier-2 queue with circuit-breaker fallback to `NEEDS_REVIEW`.
  4. *Analytics scans*: Sink redacted verdicts into partitioned Parquet/ClickHouse tables for sliding-window drift queries.

## Visual Verification & Screenshots

### 100k Offline Benchmark Dashboard (`report.html`)
![100k Benchmark Overview and Ablations](docs/screenshots/report_overview.png)

### Continuous Drift Alerts (`v2.1`) & Audit Merkle Root
![Drift Alerts and Global Merkle Root](docs/screenshots/report_drift.png)

### Optional Live Auditor (`POST /audit`) with Automatic PII Redaction
![FastAPI Single-Call Auditor with PII Redaction](docs/screenshots/api_inspector.png)

### Offline Docker Test Suite (`--network=none`, 57/57 Passed)
![Docker Offline Test Suite 57 Passed](docs/screenshots/docker_tests.jpg)
