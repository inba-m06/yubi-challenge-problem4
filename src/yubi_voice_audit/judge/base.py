"""Tier-2 Judge interface for resolving gray-band compliance cases."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Sequence

from yubi_voice_audit.schemas import CallRecord, JudgeResult, Violation


class Judge(ABC):
    """Abstract Tier-2 judge evaluated only on ambiguous gray-band rule hits."""

    @abstractmethod
    def score(self, call: CallRecord, rule_hits: Sequence[Violation]) -> JudgeResult:
        """Score an already-redacted call with gray-band rule hits."""
