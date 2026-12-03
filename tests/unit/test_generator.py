"""Unit tests for DEV and HELD-OUT synthetic dataset generators."""

from __future__ import annotations

from pathlib import Path

from yubi_voice_audit.data.generator import ALL_RULES, generate_dataset, write_dataset
from yubi_voice_audit.rules.registry import RuleRegistry


def test_generators_are_deterministic_and_disjoint() -> None:
    """Same seed reproduces identical dataset; DEV and HELD-OUT differ in content."""
    dev1, lbl1 = generate_dataset(200, seed=42, split="dev")
    dev2, lbl2 = generate_dataset(200, seed=42, split="dev")
    held, lbl_held = generate_dataset(200, seed=9999, split="heldout")

    assert [c.model_dump() for c in dev1] == [c.model_dump() for c in dev2]
    assert lbl1 == lbl2
    assert dev1[0].turns[0].text != held[0].turns[0].text

    covered = {r for lbl in lbl_held for r in lbl.injected_rules}
    assert set(ALL_RULES) == covered


def test_generator_matches_rule_engine_on_dev_and_heldout(tmp_path: Path) -> None:
    """Clean/hard-negative calls stay clean and injected rule violations trigger expected rules."""
    reg = RuleRegistry.from_yaml()
    for split, seed in (("dev", 42), ("heldout", 9999)):
        calls, labels = generate_dataset(300, seed=seed, split=split)  # type: ignore[arg-type]
        write_dataset(calls, labels, tmp_path / f"{split}_calls.jsonl", tmp_path / f"{split}_gt.jsonl")
        assert (tmp_path / f"{split}_calls.jsonl").exists()
        assert (tmp_path / f"{split}_gt.jsonl").exists()

        for call, lbl in zip(calls, labels):
            if lbl.injected_rules == ("R13",) and len(call.turns) == 3 and call.turns[-1].ts and "09:" in call.turns[-1].ts:
                # 4th cross-call repeat is checked by pipeline pre-pass, not single-call evaluate()
                continue
            hits, errs = reg.evaluate(call)
            assert not errs
            hit_ids = {h.rule_id for h in hits}
            if lbl.expected_status == "CLEAN":
                assert not hit_ids, f"{split} false positive on {call.call_id}: {hits}"
            else:
                for expected_rule in lbl.injected_rules:
                    assert expected_rule in hit_ids, (
                        f"{split} missed {expected_rule} on {call.call_id}: turns={call.turns}"
                    )
