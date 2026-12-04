**Submission Header:** Problem 4 - AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Inbanathan M
**Institution & Roll Identifier:** Madras Institute of Technology, Anna University | 2023503538
**GitHub Repository Link:** https://github.com/inba-m06/yubi-challenge-problem4
**Target Commit Hash:** 24604e7bf914134ee5bea4406b09b1286a71b4cc

## 1. Problem Definition
Imagine an AI voice agent making 100,000 daily loan servicing, KYC, collection, and bond calls across English, Hindi, Tamil, and Hinglish. One bad call—a threat, leaked balance, or 10 pm call—breaches RBI Fair Practices or TRAI DND rules. The auditor must be deterministic and fail-closed, catch single-turn and cross-turn/cross-call violations, persist zero raw PII, and write a tamper-evident ledger.

## 2. Solution Approach with Use Case
1. **Ingest (`ingest/`):** Calls stream via a concurrent `BoundedCallQueue`. Pydantic v2 validates schemas, deduplicates `call_id`, and writes PII-scrubbed malformed lines to `dlq.jsonl`.
2. **Rank & Shard (`pipeline/`):** A pre-pass ranks daily customer attempts (`R13`) before routing calls via `blake2b(call_id) % N` to isolated workers.
3. **Evaluate (`rules/`):** 14 declarative YAML rules (`policies/rules.yaml`) run as pure functions inside per-rule exception boundaries.
4. **Judge & Verdict (`judge/`, `verdict/`):** Hard hits force `VIOLATION`; rule errors force `NEEDS_REVIEW`. Only gray-band hits (`0.45..0.85`) pass a redacted call to Tier-2 `Judge.score()`.
5. **Scrub, Chain & Report (`redact/`, `audit/`, `monitor/`, `report/`):** Redacted verdicts append to per-shard SHA-256 chains with Merkle roots, drive CUSUM/z-score drift alerts and FNR sampling, and output `metrics.json` and `report.html`.

**Main trade-off:** I chose deterministic rules and Verhoeff/Luhn checksums over auditing every call with an LLM. LLMs are slow, costly at 100k/day, non-deterministic, and risk PII egress, so an optional LLM sees only redacted gray-band calls and never downgrades hard hits.

## 3. User Interface Design
A `rich` CLI (`python -m yubi_voice_audit run|generate|verify-audit|benchmark|report`, wrapped by `make run`) outputs KPIs, `metrics.json`, and offline `report.html`. An optional FastAPI service (`api.py`) exposes `/audit`, `/health`, `/metrics`, and a static tester outside `make run`.

## 4. System Architecture & Technical Approach
Given call $c=(m,\langle t_0,\dots,t_{k-1}\rangle)$ and policy digest $h_{\mathcal{R}}=\text{SHA-256}(\text{canonical}(\mathcal{R}))$, each rule $r_i(c,\theta_i)$ returns redacted violations with confidence $\alpha\in[0,1]$. Hard hits (`hard_rule` $\land\ \alpha\ge0.85$) force `VIOLATION`; errors force `NEEDS_REVIEW`.
- **Multilingual normalization & redaction:** NFKC, zero-width/leetspeak folding (alphabetic tokens only so amounts stay intact), quote stripping, Indic pre/post-negation (`normalize.py`), length-pruned `rapidfuzz`, and Verhoeff/Luhn + cross-turn PII checks (`scrubber.py`).
- **Tamper-evident ledger:** Single shard writers append `SHA-256(prev_hash || canonical_json(record))` and periodic Merkle roots (`manifest.json`), detecting edits, inserts, middle/tail deletions, and reordering without locks.

## 5. Invariants, Concurrency & Edge Conditions
`tests/invariants/` and `tests/property/` prove 9 invariants: fail-closed recall=1.0 on deterministic hard rules and `NEEDS_REVIEW` on errors (`I1`, `I8`); exactly-once verdicts across duplicates, shuffles, and crashes (`I2`); byte-identical output for 1 vs 4 workers (`I3`); tamper/delete/reorder/insert detection (`I4`); zero raw PII on disk (`I5`); idempotent reruns (`I6`); bounded queue under 10x bursts (`I7`); and judge safety (`I9`). Edge tests cover empty/1/500-turn transcripts, nulls, invalid timezones, emoji, RTL, `08:00`/`19:00` bounds, and Hypothesis fuzzing.

## 6. Empirical Benchmarks & Performance Metrics
**Environment:** Python `3.11.9`, `8` CPUs; local Windows (`16,186 MB` RAM) and offline Docker `python:3.11.9-slim` (`1,962 MB` RAM). 100k/day averages `1.16 calls/s` (`11.57` 10x burst).
- **100k HELD-OUT:** Local `91.58s` (`1,091.96 calls/s`, `p50=5.45ms`, `p99=13.51ms`); Docker `728.03 calls/s` (`p50=3.91ms`, `p95=8.27ms`, `p99=11.36ms`); audit chain verified (`100k` records). **Docker `make run` (10k):** `17.09s` (`< 3 min`); `make docker-test`: `57/57` passed.
- **DEV (5k) & HELD-OUT (100k):** `P=1.0000, R=1.0000, F1=1.0000` (CI `[0.9999, 1.0]`). *Caveat:* synthetic templates are cleaner than real ASR noise, requiring continuous review sampling.
- **Ablation (5k HELD-OUT):** Naive keywords (`P=0.5585, R=0.3393, F1=0.4222`, `298 FP, 734 FN`) vs Rules-Only (`P=1.0, R=0.9874, F1=0.9937`, `14 NEEDS_REVIEW`) vs Rules+Judge (`P=1.0, R=1.0, F1=1.0`).
- **Monitoring:** Detected `v2.1` drift (`0.2214 -> 0.4417`, `z=67.452`, `CUSUM=4258.357`); `3,618` sampled `CLEAN` calls gave `0` FNs (`FNR=0.0`, CI `[0.0, 0.0011]`).

## 7. Trade-Off Analysis & Scalability Limits
At `1,091.96 calls/s` (~94x burst headroom), **1M calls/day** (~116/s burst) hits JSONL ingestion, global `R13` sorting, disk flushes, and LLM latency. **Remediation:** Kafka partitioned by `customer_id_hash`, stateless Kubernetes rule pods, S3/GCS Merkle chains, async LLM queue, and Parquet/ClickHouse.

## 8. AI Assistance Audit Log
Logged in `docs/AI_AUDIT_NOTES.md`:

| Who | Contribution |
|---|---|
| Me (Inbanathan M) | Chose Problem 4, fail-closed design, 14 rules, invariants `I1`–`I9`, 1M/day plan; ran tests/benchmarks, verified fixes |
| Google Antigravity (Gemini) | Built pipeline, rules, ledger, generators, tests; diagnosed failing tests |
| Claude | Reviewed architecture/trade-offs, explained codebase for defense, refined wording |
| ChatGPT | Brainstormed edge cases, test ideas, wording feedback |

Bugs fixed: (1) `rs` in `"First"` skipped split-PII redaction (`\b`); (2) `ZoneInfo("Asia/Kolkata")` crashed without OS `tzdata` (offset fallback); (3) Hindi `"धमकी नहीं देंगे"` broke `\w` and pre-negation (whitespace tokens + 3-token Indic post-negation); (4) `ValidationError` leaked raw PII to `dlq.jsonl` (stripped `input_value` + redacted); (5) `BoundedCallQueue(4096)` deadlocked at 10k calls (producer thread); (6) `or we will` bled negation and `"compliance"` misled heuristic judge.
