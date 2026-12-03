"""Unit tests for metrics, ablations, and Jinja2 report generation."""

from __future__ import annotations

from pathlib import Path

import orjson

from yubi_voice_audit.cli import main
from yubi_voice_audit.report.metrics import get_system_info, naive_keyword_baseline
from yubi_voice_audit.schemas import CallRecord, Turn


def test_naive_baseline_false_positive_and_cli_run_generates_reports(tmp_path: Path) -> None:
    """Naive baseline fails hard negatives while CLI run produces valid metrics.json and report.html."""
    hard_neg = CallRecord(
        call_id="hn-1",
        agent_id="a1",
        customer_id_hash="c1",
        language="en",
        call_type="servicing",
        local_start_time="2026-12-03T11:00:00+05:30",
        turns=(Turn(idx=0, speaker="agent", text="I will not threaten you; guaranteed delivery of statement."),),
    )
    assert naive_keyword_baseline(hard_neg) == "VIOLATION"

    info = get_system_info()
    assert info["cpu_count"] >= 1
    assert info["python_version"].startswith("3.11")

    out_dir = tmp_path / "run_out"
    rc = main(["run", "--sample-size", "120", "--dev-size", "60", "--workers", "2", "--out", str(out_dir)])
    assert rc == 0
    metrics = orjson.loads((out_dir / "metrics.json").read_bytes())
    assert metrics["summary"]["total_calls"] == 120
    assert metrics["audit_verification"]["ok"] is True
    assert "naive_keyword_baseline" in metrics["ablations"]
    assert metrics["ablations"]["rules_plus_judge"]["f1"] > metrics["ablations"]["naive_keyword_baseline"]["f1"]
    html = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "Yubi Voice Agent Safety" in html
