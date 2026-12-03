"""Declarative YAML policy loader, plugin registry, and isolated rule execution."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable

import orjson
import yaml

from yubi_voice_audit.redact.scrubber import redact_text
from yubi_voice_audit.schemas import CallRecord, Severity, Violation

RuleFn = Callable[[CallRecord, dict[str, Any]], list[Violation]]

_BUILTIN_HANDLERS: dict[str, RuleFn] = {}
DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "rules.yaml"


def register_rule(rule_id: str) -> Callable[[RuleFn], RuleFn]:
    """Decorator to register a built-in pure rule handler by rule_id."""

    def _decorator(fn: RuleFn) -> RuleFn:
        _BUILTIN_HANDLERS[rule_id] = fn
        return fn

    return _decorator


@dataclass(frozen=True)
class RuleSpec:
    """Declarative rule specification loaded from YAML policy config."""

    id: str
    name: str
    severity: Severity
    rule_type: str
    hard_rule: bool
    enabled: bool
    description: str
    params: dict[str, Any]


def _compute_rules_hash(specs: tuple[RuleSpec, ...]) -> str:
    payload = [
        {
            "id": s.id,
            "name": s.name,
            "severity": s.severity,
            "type": s.rule_type,
            "hard_rule": s.hard_rule,
            "enabled": s.enabled,
            "params": s.params,
        }
        for s in specs
        if s.enabled
    ]
    canonical = orjson.dumps(payload, option=orjson.OPT_SORT_KEYS)
    return hashlib.sha256(canonical).hexdigest()


class RuleRegistry:
    """Isolated rule registry pairing YAML policy specs with pure rule functions."""

    def __init__(
        self,
        specs: tuple[RuleSpec, ...],
        handlers: dict[str, RuleFn] | None = None,
    ) -> None:
        self._specs = specs
        self._handlers: dict[str, RuleFn] = (
            dict(handlers) if handlers is not None else dict(MappingProxyType(_BUILTIN_HANDLERS))
        )
        self._rules_hash = _compute_rules_hash(specs)

    @property
    def specs(self) -> tuple[RuleSpec, ...]:
        """All loaded rule specifications."""
        return self._specs

    @property
    def rules_hash(self) -> str:
        """Deterministic SHA-256 hash of active declarative rules."""
        return self._rules_hash

    def register(self, rule_id: str) -> Callable[[RuleFn], RuleFn]:
        """Register or override a pure rule handler on this registry instance."""

        def _decorator(fn: RuleFn) -> RuleFn:
            self._handlers[rule_id] = fn
            return fn

        return _decorator

    @classmethod
    def from_yaml(cls, policy_path: Path | None = None) -> "RuleRegistry":
        """Load rule specs from YAML and bind registered built-in handlers."""
        import yubi_voice_audit.rules.contextual  # noqa: F401
        import yubi_voice_audit.rules.stateful  # noqa: F401
        import yubi_voice_audit.rules.stateless  # noqa: F401

        path = policy_path or DEFAULT_POLICY_PATH
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        raw_rules = raw.get("rules", [])
        specs: list[RuleSpec] = []
        for item in raw_rules:
            specs.append(
                RuleSpec(
                    id=str(item["id"]),
                    name=str(item["name"]),
                    severity=item["severity"],
                    rule_type=str(item.get("type", "stateless")),
                    hard_rule=bool(item.get("hard_rule", True)),
                    enabled=bool(item.get("enabled", True)),
                    description=str(item.get("description", "")),
                    params={
                        k: tuple(v) if isinstance(v, list) else v
                        for k, v in (item.get("params") or {}).items()
                    },
                )
            )
        return cls(specs=tuple(specs))

    def evaluate(
        self,
        call: CallRecord,
        runtime_context: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[list[Violation], list[str]]:
        """Run all enabled rules in isolation; never suppress hits or leak raw PII."""
        violations: list[Violation] = []
        errors: list[str] = []
        ctx_map = runtime_context or {}

        for spec in self._specs:
            if not spec.enabled:
                continue
            handler = self._handlers.get(spec.id)
            if handler is None:
                errors.append(f"{spec.id}: missing handler")
                continue
            merged_params: dict[str, Any] = {
                **spec.params,
                **ctx_map.get(spec.id, {}),
                "_severity": spec.severity,
                "_hard_rule": spec.hard_rule,
            }
            try:
                hits = handler(call, merged_params)
                for hit in hits:
                    safe_span = redact_text(hit.evidence_span)[:180]
                    safe_expl = redact_text(hit.explanation)
                    violations.append(
                        hit.model_copy(
                            update={"evidence_span": safe_span, "explanation": safe_expl}
                        )
                    )
            except Exception as exc:  # noqa: BLE001 — Rule Isolation Invariant I8
                errors.append(f"{spec.id}: {type(exc).__name__}: {exc}")

        return violations, errors
