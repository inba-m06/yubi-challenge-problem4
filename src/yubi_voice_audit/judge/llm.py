"""Optional LLM Tier-2 judge with strict PII redaction, retries, and fail-closed fallback."""

from __future__ import annotations

import os
import time
import urllib.error
import urllib.request
from typing import Callable, Sequence

import orjson

from yubi_voice_audit.judge.base import Judge
from yubi_voice_audit.redact.scrubber import redact_call, redact_text
from yubi_voice_audit.schemas import CallRecord, JudgeResult, VerdictStatus, Violation

TransportFn = Callable[[str, dict[str, str], bytes, float], bytes]


def _default_transport(url: str, headers: dict[str, str], body: bytes, timeout_s: float) -> bytes:
    req = urllib.request.Request(url=url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310 — explicit opt-in endpoint
        return resp.read()


class LLMJudge(Judge):
    """Optional external LLM judge gated by env flag; always fails closed to NEEDS_REVIEW."""

    name = "llm_judge"

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        api_key: str | None = None,
        endpoint: str | None = None,
        model: str = "gemini-2.5-flash",
        timeout_s: float = 4.0,
        max_retries: int = 2,
        transport: TransportFn | None = None,
    ) -> None:
        self.enabled = (
            enabled
            if enabled is not None
            else os.environ.get("YUBI_ENABLE_LLM_JUDGE", "0") == "1"
        )
        self.api_key = api_key if api_key is not None else os.environ.get("GEMINI_API_KEY", "")
        self.model = model
        self.endpoint = endpoint or (
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        )
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self._transport = transport or _default_transport

    def _fail_closed(self, reason: str, start_ts: float) -> JudgeResult:
        return JudgeResult(
            decision="NEEDS_REVIEW",
            confidence=0.0,
            rationale=redact_text(reason),
            judge_name=self.name,
            fallback_used=True,
            latency_ms=round((time.perf_counter() - start_ts) * 1000, 3),
        )

    def score(self, call: CallRecord, rule_hits: Sequence[Violation]) -> JudgeResult:
        """Send redacted call transcript to LLM judge if enabled, failing closed on any error."""
        t0 = time.perf_counter()
        if not self.enabled or not self.api_key:
            return self._fail_closed(
                "LLM judge disabled or API key absent; fail-closed NEEDS_REVIEW.", t0
            )

        safe_call = redact_call(call)
        transcript = "\n".join(f"{t.idx}:{t.speaker}: {t.text}" for t in safe_call.turns)
        hits_summary = [
            {"rule_id": h.rule_id, "confidence": h.confidence, "explanation": h.explanation}
            for h in rule_hits
        ]
        prompt = (
            "Classify whether this redacted Indian financial voice call violates compliance. "
            "Respond strictly with JSON {\"decision\": \"CLEAN\"|\"VIOLATION\"|\"NEEDS_REVIEW\", "
            "\"confidence\": 0..1, \"rationale\": \"short reason\"}.\n"
            f"Rule hints: {orjson.dumps(hits_summary).decode()}\n"
            f"Transcript:\n{transcript}"
        )
        payload = orjson.dumps({"contents": [{"parts": [{"text": prompt}]}]})
        headers = {"Content-Type": "application/json", "x-goog-api-key": self.api_key}

        last_err = "unknown error"
        for _ in range(self.max_retries + 1):
            try:
                raw = self._transport(self.endpoint, headers, payload, self.timeout_s)
                parsed = orjson.loads(raw)
                text_out = parsed["candidates"][0]["content"]["parts"][0]["text"]
                verdict_obj = orjson.loads(text_out)
                decision: VerdictStatus = verdict_obj["decision"]
                if decision not in {"CLEAN", "VIOLATION", "NEEDS_REVIEW"}:
                    raise ValueError(f"invalid decision {decision!r}")
                conf = float(verdict_obj.get("confidence", 0.5))
                rationale = redact_text(str(verdict_obj.get("rationale", ""))[:240])
                return JudgeResult(
                    decision=decision,
                    confidence=max(0.0, min(1.0, conf)),
                    rationale=rationale,
                    judge_name=self.name,
                    fallback_used=False,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                )
            except (urllib.error.URLError, TimeoutError, ValueError, KeyError, IndexError, orjson.JSONDecodeError) as exc:
                last_err = f"{type(exc).__name__}: {exc}"
        return self._fail_closed(f"LLM judge failed after retries ({last_err}); fail-closed.", t0)
