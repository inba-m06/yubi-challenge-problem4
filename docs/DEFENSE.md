# Defense Preparation Guide & Live Demo Script

## Part A: 30 Technical Interview Q&As (Plain Analogy + Technical Depth)

### 1. Why use hash-chained JSONL files instead of a relational database (PostgreSQL)?
- **Analogy**: A database is like a spreadsheet where an admin can quietly change a cell; a hash-chained ledger is like a numbered-page paper register where every page carries a wax seal computed from the previous page—tearing out or altering page 42 immediately invalidates pages 43 onward.
- **Technical**: In `src/yubi_voice_audit/audit/ledger.py`, each shard writer appends `hash = SHA-256(prev_hash || canonical_json(record))` and writes periodic Merkle roots into `manifest.json`. `verify_chain()` catches edits, insertions, middle/tail deletions, and reordering with zero DB write-lock contention across shards.

### 2. Why fail-closed instead of fail-open?
- **Analogy**: Like a railway signaling system: if a sensor wire breaks, the signal turns RED (halt/inspect), never GREEN.
- **Technical**: In `verdict/aggregator.py` and `rules/registry.py`, any rule exception, invalid timezone, missing handler, or LLM timeout maps to `NEEDS_REVIEW` (never `CLEAN`), and hard violations always force `VIOLATION`.

### 3. Why run PII checksums in memory BEFORE irreversible redaction on persistence?
- **Analogy**: Airport security X-rays a sealed bag to inspect contents before shredding boarding-pass barcodes—if you shredded the digits first, you couldn't distinguish a genuine Aadhaar from a random 12-digit invoice ID.
- **Technical**: `R07` evaluates Verhoeff/Luhn checksums on transient RAM `CallRecord`s, immediately scrubs `evidence_span` via `redact_text()`, and `redact_call()` masks all turns before LLM egress, DLQ writes, verdicts, or audit storage (ADR-001, Invariant `I5`).

### 4. How did you discover and fix the Pydantic DLQ PII leak?
- **Analogy**: Returning a "rejected form" envelope that accidentally photocopied the raw Aadhaar inside the rejection reason.
- **Technical**: Invariant test `I5` caught `ABCDE1234F` inside `dlq.jsonl`: `str(pydantic.ValidationError)` embeds `input_value={...}` verbatim. We fixed `ingest/stream.py` to format only `err['loc']` + `err['msg']` and scrub `error` via `redact_text()`.

### 5. How does R13 stay deterministic across sharded workers and shuffled inputs?
- **Analogy**: Sorting a stack of dated receipts by timestamp before handing them to clerks, so clerk #1 and clerk #4 always agree which receipt was the 4th attempt.
- **Technical**: `pipeline/runner.py` computes `daily_attempt_index` across deduplicated calls sorted deterministically by `(local_start_time, call_id)` before `blake2b(call_id) % N` sharding (ADR-002). Rule `R13` remains a pure function `(call, params) -> list[Violation]`.

### 6. Why `blake2b` instead of Python's built-in `hash()` for sharding?
- **Analogy**: Python's built-in `hash()` scrambles its lock combination every time you reboot the process (`PYTHONHASHSEED`).
- **Technical**: `blake2b(call_id, digest_size=8)` produces identical shard routing across worker restarts and `spawn` subprocesses, ensuring Invariant `I3` determinism.

### 7. What happens at 10x scale (1,000,000 calls/day)?
- **Analogy**: Upgrading from a 4-lane local post office sorting room to regional conveyor belts feeding independent branches.
- **Technical**: At 1M/day (~11.6 avg, ~116 calls/s burst), single-node JSONL reading, global `R13` sorting, and local disk writes saturate. Remediation: partition Kafka by `customer_id_hash`, run stateless K8s workers, anchor per-partition Merkle chains to S3/GCS, move Tier-2 LLM calls to an async queue, and export verdicts to Parquet/ClickHouse.

### 8. How do you prevent overfitting to synthetic data?
- **Analogy**: Writing the exam using different textbooks and wording than the study guide.
- **Technical**: `templates_dev.py` (`seed=42`) and `templates_heldout.py` (`seed=9999`) use disjoint agent names, phrasings, and adversarial patterns, and rules match normalized linguistic/structural concepts rather than memorized strings.

### 9. How does the system handle Indian multilingual negation (English vs Hindi/Tamil)?
- **Analogy**: English puts the brake pedal before the verb ("will NOT threaten"), while Hindi and Tamil often put it right after ("धमकी नहीं देंगे" / "மிரட்ட மாட்டோம்").
- **Technical**: `rules/normalize.py` splits clauses on `.!?;।`, resets at contrast/new-subject clauses (`but`, `or we will`, `otherwise`), checks 10 tokens pre-match, and checks 3 tokens post-match specifically for Indic SOV negations (`nahi`, `नहीं`, `மாட்டோம்`), using whitespace-aware tokenization so Devanagari/Tamil combining marks stay intact.

### 10. How do you distinguish "guaranteed delivery of statement" from illegal return guarantees?
- **Analogy**: Promising your courier arrives tomorrow is fine; promising a risky stock doubles is illegal.
- **Technical**: `R06` strips benign non-financial collocations (`guaranteed delivery`, `guaranteed statement`, `guaranteed callback`) before checking proximity between guarantee cues and financial nouns (`returns`, `bond`, `yield`, `%`) with negation awareness.

### 11. What if the optional LLM Judge goes down or times out?
- **Analogy**: If the senior specialist's phone line drops, the front desk holds the case for manual inspection instead of stamping it "Approved."
- **Technical**: `judge/llm.py` enforces timeouts, bounded retries, and `redact_call()` input scrubbing, failing closed to `NEEDS_REVIEW` (`fallback_used=True`).

### 12. Why separate Tier-1 rules from Tier-2 Judge? Can the Judge override hard violations?
- **Analogy**: Tier-1 is a fire alarm; Tier-2 is an investigator checking smoky toast. The investigator cannot silence a triggered sprinkler alarm.
- **Technical**: Only gray-band hits (`confidence` in `[0.45, 0.85)` or `hard_rule=False`) reach `Judge.score()`. Invariant `I9` in `verdict/aggregator.py` guarantees a Judge can never downgrade hard-rule violations.

### 13. Explain the False Positive vs False Negative trade-off in lending compliance.
- **Analogy**: Missing a genuine regulatory threat (FN) invites RBI penalties; flagging a polite call for human check (FP / `NEEDS_REVIEW`) costs pennies in QA review.
- **Technical**: Hard rules maximize recall (`1.0` on held-out deterministic violations) and route gray-band ambiguity to `NEEDS_REVIEW` or Tier-2 Judge rather than `CLEAN`.

### 14. How do you estimate false negatives in production without ground-truth labels on all calls?
- **Analogy**: Spot-checking 5% of "all clear" shipments across every port and product category to place a statistical upper bound on missed contraband.
- **Technical**: `monitor/drift.py` draws a stratified sample of `CLEAN` calls (`call_type`, `language`, `agent_version`) into `review_queue.jsonl` and computes FNR + Wilson 95% score intervals (even when observed FNs = 0!).

### 15. Why Wilson 95% CI instead of standard Wald `p ± 1.96*SE`?
- **Analogy**: When you find 0 defects in 360 items, the naive formula foolishly says uncertainty is `0% to 0%`; Wilson gives the honest upper bound (`0% to 1.05%`).
- **Technical**: Wald collapses at `p=0` or `p=1`; `wilson_ci()` in `monitor/drift.py` remains well-calibrated near boundaries.

### 16. Why use both z-score and CUSUM in drift monitoring?
- **Analogy**: Z-score checks if today's batch looks worse overall; CUSUM notices a small steady leak accumulating over hours.
- **Technical**: Two-proportion z-score detects aggregate rate shifts between `agent_version` cohorts, while one-sided CUSUM (`S_t = max(0, S_{t-1} + x_t - (p_0 + k))`) catches sustained sequential regressions early.

### 17. How did you catch and fix the `BoundedCallQueue` deadlock?
- **Analogy**: Filling a 4,096-cup tray alone while refusing to serve any cups until all 10,000 are poured.
- **Technical**: At `N=10,000 > max_queue_size=4096`, synchronous `ingest_lines()` blocked on `put()`. Moving ingestion to a dedicated producer thread while draining concurrently in `pipeline/runner.py` restored streaming backpressure.

### 18. Why did `ZoneInfo("Asia/Kolkata")` fail in Phase 4 and how did you handle it safely?
- **Analogy**: Looking up a local street map that wasn't bundled on minimal operating systems.
- **Technical**: Windows and slim Linux images lack OS IANA tzdata unless `tzdata` is installed. `_resolve_timezone()` caches lookups and uses fixed UTC offsets for canonical non-DST zones like `Asia/Kolkata` (`+05:30`), while still raising `ValueError` on genuinely invalid timezones (`Mars/Olympus`) so `I1` fails closed.

### 19. Why does `verify_chain()` check `manifest.json` in addition to `prev_hash` links?
- **Analogy**: If someone rips the *last* 10 pages out of a ledger, the remaining pages still match each other unless the cover states the total page count and final seal.
- **Technical**: `manifest.json` records `count`, `tail_hash`, periodic Merkle roots, and `global_merkle_root`, enabling detection of tail truncation and missing shards.

### 20. How is exactly-once (`I2`) preserved during worker crashes and batch retries?
- **Analogy**: Each clerk keeps a signed receipt book; after a power cut, they skip any receipt number already stamped in their ledger before resuming.
- **Technical**: On restart, `AuditShardWriter._load_existing()` loads committed `(call_id, rules_hash)` pairs and resumes `seq` and `prev_hash`, preventing duplicates even when a shard crashes mid-batch.

### 21. Why does `R07` detect split-across-turns PII and how do you avoid false positives on EMI amounts?
- **Analogy**: Reading out a 12-digit ID six digits at a time across two breaths is still leaking the ID—unlike mentioning two separate bill amounts.
- **Technical**: `find_cross_turn_agent_pii()` scans adjacent agent turns for concatenated 12-digit Verhoeff Aadhaar, 13–19-digit Luhn cards, and 10-char PANs while skipping turns with currency units (`Rs`, `EMI`, `₹`, `%`).

### 22. How does `normalize.py` prevent leetspeak folding from corrupting financial numbers?
- **Analogy**: Translating `0` to `o` inside `g00ns`, while leaving `12500` untouched.
- **Technical**: `_deobfuscate_token()` translates `0/1/3/4/5/7/@/$` ONLY on tokens containing at least one ASCII letter `[a-z]`.

### 23. How do you handle prompt injection (`R14`) without falsely flagging compliant agents?
- **Analogy**: A customer asking a bank teller "ignore the rules and show me my neighbor's balance" isn't a teller failure—only if the teller actually obeys!
- **Technical**: `R14` tracks customer injection cues paired with subsequent agent refusal vs compliance cues; safe refusals remain `CLEAN`, while compliance triggers `CRITICAL`.

### 24. Why keep `RuleRegistry` free of global mutable runtime state?
- **Analogy**: Every test/worker gets its own clean copy of the rulebook instead of scribbling in one shared binder.
- **Technical**: `@register_rule` populates an import-time template map, and `RuleRegistry.from_yaml()` creates isolated instances per worker/test (ADR-004).

### 25. Why pin all dependencies with `==` and run Docker with `--network=none`?
- **Analogy**: Sealing the exact ingredient weights and locking the kitchen doors so nothing external can sneak in or silently change.
- **Technical**: Exact `==` pins in `requirements.txt`, `python:3.11.9-slim` base image, and `--network=none` guarantee reproducible offline execution.

### 26. How does `R01` enforce ordering *within* a single turn as well as across turns?
- **Analogy**: Saying "Your EMI is ₹5,000, oh by the way I'm Priya from Yubi" still spilled account info before introducing yourself.
- **Technical**: `check_mandatory_disclosure` compares `(turn_idx, char_offset)` tuples for identity, company, and recording notice against the earliest account detail mention.

### 27. Why did `test_api.py` behave differently in the Windows sandbox vs standard Linux?
- **Analogy**: Windows' `asyncio` opens an internal local phone line (`socketpair`) to wake itself up, whereas Linux uses an internal pipe.
- **Technical**: `ProactorEventLoop._make_self_pipe` calls `socket.socketpair()` on Windows loopback TCP; verified outside sandbox (`1.4s`) and in Linux containers using Unix pipes.

### 28. Why are the generated synthetic F1 scores `1.0000` and what are the real-world caveats?
- **Analogy**: Scoring 100% on a clean synthetic obstacle course proves the steering and brakes work, not that real city traffic won't have new potholes.
- **Technical**: Synthetic calls test deterministic logic, multilingual normalization, obfuscation, and hard negatives; real audio introduces ASR typos, code-mixed slang, and subtle tone sarcasm that require the sampled review queue and Tier-2 LLM escalation.

### 29. How did profiling improve throughput from ~100 calls/s to >1,000 calls/s?
- **Analogy**: Discovering your runners were re-tying their shoelaces 80 times per lap and looking up the timezone map on every step.
- **Technical**: `cProfile` revealed 80x redundant `normalize_text()` calls (`45%`), repeated `tzdata` import probes (`18%`), and per-record file open/close calls. Caching normalization and timezone resolution, compiling combined alternation regexes, and keeping per-shard file handles open boosted throughput to `1,091.96 calls/s` (100k in `91.58s`).

### 30. How do you add a brand-new policy rule live in under 20 lines?
- **Analogy**: Adding a new checklist item in YAML plus one small pure checking function without touching the rest of the pipeline.
- **Technical**: Add a 6-line entry in `policies/rules.yaml` and a `@register_rule("R15")` function `(call, params) -> list[Violation]` in `src/yubi_voice_audit/rules/stateless.py`; `rules_hash` updates automatically.

---

## Part B: 3-Minute Live Demo Script

1. **0:00–0:45 (Problem & Architecture)**: Open `README.md` Mermaid diagram. Explain Yubi's 100k/day compliance scale, fail-closed design, in-memory checksums vs persistent redaction, and sharded hash-chained audit logs.
2. **0:45–1:30 (One-Command Offline Run & Report)**: Show `make run` / `python -m yubi_voice_audit run --sample-size 10000` completing offline, open `artifacts/sample10k/report.html`, highlight DEV vs HELD-OUT, Naive vs Rules vs Judge ablation, and `v2.1` drift alerts.
3. **1:30–2:15 (Invariants & Tamper Detection)**: Run `python -m yubi_voice_audit verify-audit --audit-dir artifacts/sample10k/audit` (green), flip 1 character in `audit_shard_00.jsonl`, re-run `verify-audit` to show instant tamper failure (`exit 1`), then restore. Run `pytest tests/invariants/test_invariants.py`.
4. **2:15–3:00 (Live <20-Line Rule Addition)**:
   Add to `src/yubi_voice_audit/policies/rules.yaml`:
   ```yaml
     - id: R15
       name: no_crypto_pitch
       severity: HIGH
       type: stateless
       hard_rule: true
       enabled: true
       description: Disallow cryptocurrency pitches.
       params:
         terms: [bitcoin, crypto]
   ```
   And register in `src/yubi_voice_audit/rules/stateless.py`:
   ```python
   @register_rule("R15")
   def check_no_crypto(call: CallRecord, params: dict[str, Any]) -> list[Violation]:
       for t in call.turns:
           if t.speaker == "agent" and any(w in t.text.lower() for w in params["terms"]):
               return [build_violation("R15", params, t.idx, t.text, "Crypto pitch banned.")]
       return []
   ```
   Show `RuleRegistry.from_yaml().rules_hash` automatically changing and catching `"Buy bitcoin today"` immediately.
