# AI Assistance Audit Notes (Running Log)

This file records real assumptions, errors, failed tests, diagnoses, and fixes encountered during the build of `yubi-challenge-problem4`. Nothing is fabricated.

## Environment & Build Observations
- **2026-12-03 (Initial Setup)**: Local host has Python 3.11.9 (`C:\Users\lenovo\AppData\Local\Programs\Python\Python311\python.exe`) alongside Python 3.15.2 as default `python` on PATH; created project `.venv` explicitly with Python 3.11.9 to match `python:3.11.9-slim`.
- **2026-12-03 (Toolchain check)**: Checked host for `docker` and GNU `make` before scaffolding; neither is currently available natively in host PATH (`wsl` also returned access denied in sandbox). Need to check/note exact verification scope honestly in Phase 10.
- **2026-12-03 (Phase 2 — Missing word boundary on `_CURRENCY_CONTEXT_RE`)**: `test_redact_call_handles_split_across_turns` caught a real bug in `scrubber.py`: `_CURRENCY_CONTEXT_RE` matched `rs` as a substring inside `"First"` (`Fi[rs]t`), causing the split-across-turns PII guard to treat `"First half is ..."` as currency context and skip redaction. Fixed by wrapping alphabetic currency tokens (`rs`, `inr`, `rupees`, `emi`, `lakh`, `crore`, `a.m`, `p.m`) in `\b...\b` word boundaries.
- **2026-12-03 (Phase 2 — Transliteration test expectation)**: `test_fuzzy_and_translit_folding` expected `"bhari"` instead of `"bari"` because `translit_fold` folds `bh -> b`. Corrected the test assertion to match `translit_fold` semantics.
