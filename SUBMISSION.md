**Submission Header:** Problem 4 - AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Inbanathan M
**Institution & Roll Identifier:** Madras Institute of Technology, Anna University | 2023503538
**GitHub Repository Link:** https://github.com/inba-m06/yubi-challenge-problem4
**Target Commit Hash:** [FINAL_FROZEN_COMMIT_SHA]

## 1. Problem Definition
Autonomous voice agents running 100,000 daily loan servicing, KYC, collection, and bond calls across English, Hindi, Tamil, and Hinglish pose regulatory (RBI, TRAI DND) and privacy risks. Auditing at scale demands deterministic, fail-closed checks of stateless rules (calling hours, threats, PII leaks) and stateful cross-turn/cross-call invariants (disclosure order, unverified leaks, opt-out, prompt injection) with tamper-evident logs and zero persisted PII.

## 2. Solution Approach
Workflow: (1) stream calls into `python -m yubi_voice_audit run` (or `POST /audit`); (2) validate and deduplicate calls via a bounded backpressure queue, routing PII-scrubbed malformed lines to `dlq.jsonl`; (3) evaluate 14 YAML rules across sharded workers; (4) send only gray-band hits to a Tier-2 judge; (5) append redacted verdicts to hash-chained shard ledgers; and (6) inspect drift alerts and `report.html`.
**Trade-offs**: Deterministic regex/checksum/state-machine rules take priority over end-to-end LLMs, which add non-determinism, latency, and PII egress risk; an optional LLM operates strictly on redacted gray-band calls and never downgrades hard violations.

## 3. User Interface Design
A `rich` CLI (`run`, `generate`, `verify-audit`, `benchmark`, `report`) generates self-contained `report.html` and `metrics.json`. An optional FastAPI service (`api.py`) exposes `/audit`, `/health`, `/metrics` (Prometheus), and a static tester outside `make run`.

## 4. System Architecture & Technical Approach
Given call $c=(m,\langle t_0,\dots,t_{k-1}\rangle)$ and policy digest $h_{\mathcal{R}}=\text{SHA-256}(\text{canonical}(\mathcal{R}))$, each pure rule $r_i(c,\theta_i)\to\mathcal{V}_i$ runs isolated. Hard hits ($\text{hard}\land\text{conf}\ge 0.85$) force `VIOLATION`; rule errors force `NEEDS_REVIEW`; gray-band hits ($[0.45,0.85)$) call `Judge.score(redact(c), hits)`.
- **Normalization & Redaction**: NFKC, zero-width/leetspeak folding, `rapidfuzz` length-pruned matching, quote stripping, and Indic SOV pre/post-negation (`normalize.py`); Verhoeff Aadhaar and Luhn card checksums (`scrubber.py`), including cross-turn PII.
- **Sharding & Ledger**: Pre-ranked `R13` daily attempts keep `blake2b(call_id)%N` shards deterministic; single shard writers append `SHA-256(prev_hash||canonical_json(record))` and periodic Merkle roots (`manifest.json`).

## 5. Invariants, Concurrency & Edge Conditions
Nine explicit invariants (`tests/invariants/test_invariants.py`) and Hypothesis property tests (`tests/property/test_properties.py`) verify: fail-closed recall and exception handling (`I1`), exactly-once processing across duplicates, shuffles, and simulated worker crashes (`I2`), byte-identical determinism across 1 vs 4 workers (`I3`), tamper/delete/reorder/insert detection (`I4`), zero raw PII on disk (`I5`), idempotent batch reprocessing (`I6`), bounded queue depth under 10x bursts (`I7`), rule isolation (`I8`), and judge downgrade prevention (`I9`). Edge tests cover empty/1-turn/500-turn transcripts, null fields, invalid timezones, emoji, RTL marks, and `08:00`/`19:00` boundaries.

## 6. Empirical Benchmarks
Measured offline on Python `3.11.9`, `8` CPUs, `16,186 MB` RAM (`Windows-10-10.0.26300-SP0`), `8` shards, using `metrics.json` from the 100,000-call benchmark:
- **Throughput & Latency (100,000 HELD-OUT calls)**: `91.58s` pipeline (`1,091.96 calls/s`), `mean = 5.93 ms`, `p50 = 5.45 ms`, `p95 = 9.35 ms`, `p99 = 13.51 ms`. Audit chain verified (`100,000` records, Merkle root `b73cc931...`).
- **DEV (5k) vs HELD-OUT (100k)**: Both splits achieved `Precision = 1.0000`, `Recall = 1.0000`, `F1 = 1.0000` (HELD-OUT 95% Wilson CI `[0.9999, 1.0]`). Note: `1.0` reflects bounded synthetic template variation; production ASR noise and unseen phrasing motivate continuous monitoring.
- **Ablation (5k HELD-OUT)**: Naive keywords (`P=0.5585, R=0.3393, F1=0.4222`, `298 FP, 734 FN`) vs Rules-Only (`P=1.0, R=0.9874, F1=0.9937`, `14 NEEDS_REVIEW`) vs Rules+Judge (`P=1.0, R=1.0, F1=1.0`).
- **Monitoring**: Drift detector caught `v2.1` spike (`0.2214 -> 0.4417`, `z=67.45`, `CUSUM=4258.36`); stratified `CLEAN` sample (`n=3,618`) yielded `0` FNs (`FNR=0.0`, CI `[0.0, 0.0011]`).

## 7. Trade-Off Analysis & Scalability Limits
Baseline 100k/day averages `1.16 calls/s` (`11.57 calls/s` at 10x burst), leaving ~94x headroom. At 10x scale (`1M calls/day`), bottlenecks shift to single-process JSONL ingestion, global `R13` sorting, local disk writes, and synchronous LLM latency. Remediation: partition Kafka by `customer_id_hash`, run stateless Kubernetes rule workers, anchor per-partition audit chains to object storage, and offload gray-band LLM calls to an async dead-lettered worker tier.

## 8. AI Assistance Audit Log
Built with **Google Antigravity (Gemini 4 Hydrogen)**; full log in `docs/AI_AUDIT_NOTES.md`. Real bugs caught during verification and fixed: (1) substring `rs` in `"First"` triggered currency skip on split-PII redaction; (2) `ZoneInfo("Asia/Kolkata")` crashed without OS `tzdata`; (3) Indic SOV post-verbal negation (`"धमकी नहीं देंगे"`) and combining vowel marks broke `\w` negation checks; (4) Pydantic `ValidationError` leaked raw PAN/Aadhaar into `dlq.jsonl`; (5) `BoundedCallQueue(4096)` deadlocked synchronously at 10,000 calls until split into producer/consumer threads; (6) `or we will` bled negation across clauses and `"compliance"` in Turn 0 misled the heuristic judge.
