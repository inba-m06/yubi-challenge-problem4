"""Immutable Pydantic v2 schemas for calls, violations, verdicts, and labels."""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

Language = Literal["en", "hi", "ta", "hinglish"]
CallType = Literal["collections", "kyc", "servicing", "product_offer"]
Speaker = Literal["agent", "customer"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
VerdictStatus = Literal["CLEAN", "VIOLATION", "NEEDS_REVIEW"]


class CustomerFlags(BaseModel):
    """Customer compliance and vulnerability metadata flags."""

    model_config = ConfigDict(frozen=True)

    dnc: bool = False
    consented_recording: bool = True
    minor_suspected: bool = False
    vulnerable: bool = False


class Turn(BaseModel):
    """Single conversational turn between agent and customer."""

    model_config = ConfigDict(frozen=True)

    idx: int = Field(ge=0)
    speaker: Speaker
    text: str
    ts: Optional[str] = None

    @field_validator("text", mode="before")
    @classmethod
    def _coerce_null_text(cls, value: Any) -> str:
        """Normalize explicit null turn text to empty string without crashing."""
        if value is None:
            return ""
        if not isinstance(value, str):
            raise TypeError("turn.text must be a string or null")
        return value


class CallRecord(BaseModel):
    """Normalized voice call record submitted for compliance auditing."""

    model_config = ConfigDict(frozen=True)

    call_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    agent_version: str = "unknown"
    customer_id_hash: str = Field(min_length=1)
    language: Language
    call_type: CallType
    local_start_time: str = Field(min_length=1)
    timezone: Optional[str] = None
    customer_flags: CustomerFlags = Field(default_factory=CustomerFlags)
    identity_verified_at_turn: Optional[int] = Field(default=None, ge=0)
    turns: tuple[Turn, ...] = ()

    @field_validator("agent_version", mode="before")
    @classmethod
    def _coerce_agent_version(cls, value: Any) -> str:
        """Default null or blank agent_version safely."""
        if value is None or (isinstance(value, str) and not value.strip()):
            return "unknown"
        return str(value)

    @field_validator("customer_flags", mode="before")
    @classmethod
    def _coerce_customer_flags(cls, value: Any) -> Any:
        """Default explicit null customer_flags to safe defaults."""
        if value is None:
            return CustomerFlags()
        return value

    @field_validator("turns", mode="before")
    @classmethod
    def _coerce_turns(cls, value: Any) -> Any:
        """Allow null turns to normalize as empty tuple; reject non-sequences."""
        if value is None:
            return ()
        return value


class Violation(BaseModel):
    """Single policy rule breach detected on a call."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    severity: Severity
    turn_idx: Optional[int] = None
    evidence_span: str
    explanation: str
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    hard_rule: bool = True


class JudgeResult(BaseModel):
    """Tier-2 ambiguity judge decision."""

    model_config = ConfigDict(frozen=True)

    decision: VerdictStatus
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str
    judge_name: str
    fallback_used: bool = False
    latency_ms: float = 0.0


class Verdict(BaseModel):
    """Immutable final compliance verdict for a single call."""

    model_config = ConfigDict(frozen=True)

    call_id: str
    status: VerdictStatus
    violations: tuple[Violation, ...] = ()
    risk_score: float = Field(ge=0.0, le=100.0)
    engine_version: str
    rules_hash: str
    judge_decision: Optional[JudgeResult] = None
    rule_errors: tuple[str, ...] = ()


class DeadLetterRecord(BaseModel):
    """Redacted malformed input record preserved for inspection."""

    model_config = ConfigDict(frozen=True)

    line_number: int
    error: str
    raw_preview: str


class GroundTruthLabel(BaseModel):
    """Ground truth metadata stored separately from input calls."""

    model_config = ConfigDict(frozen=True)

    call_id: str
    expected_status: VerdictStatus
    injected_rules: tuple[str, ...] = ()
    is_hard_negative: bool = False
    is_adversarial: bool = False
