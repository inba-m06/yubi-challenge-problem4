"""Command-line interface for yubi_voice_audit."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

import orjson
from rich.console import Console
from rich.table import Table

from yubi_voice_audit import __version__
from yubi_voice_audit.audit.ledger import verify_chain
from yubi_voice_audit.data.generator import generate_dataset, write_dataset
from yubi_voice_audit.monitor.drift import analyze_drift, estimate_false_negative_rate, sample_review_queue
from yubi_voice_audit.pipeline.runner import compute_daily_attempt_ranks, run_pipeline
from yubi_voice_audit.report.html_report import write_reports
from yubi_voice_audit.report.metrics import (
    compute_ablations,
    compute_latency_stats,
    evaluate_predictions,
    get_system_info,
)
from yubi_voice_audit.schemas import CallRecord, GroundTruthLabel, Verdict


def _load_calls_list(path: Path) -> list[CallRecord]:
    return [CallRecord.model_validate(orjson.loads(r)) for r in path.read_bytes().splitlines() if r.strip()]


def _load_labels_map(path: Path) -> dict[str, GroundTruthLabel]:
    out: dict[str, GroundTruthLabel] = {}
    for raw in path.read_bytes().splitlines():
        if raw.strip():
            lbl = GroundTruthLabel.model_validate(orjson.loads(raw))
            out[lbl.call_id] = lbl
    return out


def _load_verdicts_list(path: Path) -> list[Verdict]:
    return [Verdict.model_validate(orjson.loads(r)) for r in path.read_bytes().splitlines() if r.strip()]


def _run_full_eval(
    *,
    sample_size: int,
    dev_size: int,
    workers: int | None,
    out_dir: Path,
    input_path: Path | None = None,
    labels_path: Path | None = None,
    title: str = "Yubi Voice Audit Run Summary",
) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    calls_file = input_path or (out_dir / "heldout_calls.jsonl")
    labels_file = labels_path or (out_dir / "heldout_labels.jsonl")
    if input_path is None:
        h_calls, h_labels = generate_dataset(sample_size, seed=9999, split="heldout")
        write_dataset(h_calls, h_labels, calls_file, labels_file)

    res = run_pipeline(calls_file, out_dir, workers=workers)
    verify = verify_chain(res.audit_dir)
    calls_list = _load_calls_list(calls_file)
    calls_map = {c.call_id: c for c in calls_list}
    h_labels_map = _load_labels_map(labels_file) if labels_file.exists() else {}

    drift = analyze_drift(res.verdicts, calls_map)
    review = sample_review_queue(res.verdicts, calls_map, out_path=out_dir / "review_queue.jsonl")
    fnr = estimate_false_negative_rate(review, h_labels_map)
    heldout_eval = evaluate_predictions(res.verdicts, h_labels_map)

    # Evaluate DEV split for generalization gap reporting
    dev_dir = out_dir / "_dev_eval"
    dev_calls_file = dev_dir / "dev_calls.jsonl"
    dev_labels_file = dev_dir / "dev_labels.jsonl"
    d_calls, d_labels = generate_dataset(dev_size, seed=42, split="dev")
    write_dataset(d_calls, d_labels, dev_calls_file, dev_labels_file)
    dev_res = run_pipeline(dev_calls_file, dev_dir, workers=workers)
    dev_eval = evaluate_predictions(dev_res.verdicts, {l.call_id: l for l in d_labels})

    # Ablations on a bounded HELD-OUT subset (up to 5,000 calls) for fast runtime
    ab_n = min(len(calls_list), 5000)
    ab_calls = calls_list[:ab_n]
    ab_ranks = compute_daily_attempt_ranks(ab_calls)
    ablations = compute_ablations(ab_calls, h_labels_map, res.verdicts[:ab_n], ranks=ab_ranks)

    counts = {"CLEAN": 0, "VIOLATION": 0, "NEEDS_REVIEW": 0}
    for v in res.verdicts:
        counts[v.status] += 1
    tput = round(len(res.verdicts) / max(res.elapsed_seconds, 1e-6), 2)

    metrics = {
        "engine_version": __version__,
        "rules_hash": res.rules_hash,
        "summary": {
            "total_calls": len(res.verdicts),
            "counts": counts,
            "duplicates_dropped": res.ingest_duplicates,
            "dead_lettered": res.ingest_dead_lettered,
            "max_queue_depth": res.max_queue_depth,
        },
        "performance": {
            "elapsed_seconds": res.elapsed_seconds,
            "throughput_calls_per_sec": tput,
            "latency_ms": compute_latency_stats(res.latencies_ms),
            "baseline_100k_day_avg_calls_per_sec": round(100_000 / 86400, 2),
            "peak_10x_burst_calls_per_sec": round((100_000 / 86400) * 10, 2),
        },
        "dev": {"sample_count": len(d_calls), **dev_eval},
        "heldout": heldout_eval,
        "ablations": ablations,
        "monitoring": {"drift": drift, "fnr_estimate": fnr},
        "audit_verification": {
            "ok": verify.ok,
            "total_records": verify.total_records,
            "shard_count": verify.shard_count,
            "global_merkle_root": verify.global_merkle_root,
            "errors": list(verify.errors),
        },
        "environment": get_system_info(),
    }
    write_reports(metrics, out_dir)

    console = Console()
    table = Table(title=title)
    table.add_column("Metric")
    table.add_column("Value")
    table.add_row("Calls Audited", str(len(res.verdicts)))
    table.add_row("CLEAN / VIOLATION / REVIEW", f"{counts['CLEAN']} / {counts['VIOLATION']} / {counts['NEEDS_REVIEW']}")
    table.add_row("Elapsed / Throughput", f"{res.elapsed_seconds:.2f}s ({tput:.1f} calls/s)")
    table.add_row("Latency p50 / p95 / p99", f"{metrics['performance']['latency_ms']['p50_ms']} / {metrics['performance']['latency_ms']['p95_ms']} / {metrics['performance']['latency_ms']['p99_ms']} ms")
    table.add_row("DEV vs HELD-OUT F1", f"{dev_eval['overall']['f1']} vs {heldout_eval['overall']['f1']}")
    table.add_row("Audit Chain Verified", str(verify.ok))
    table.add_row("Drift Alerts", str(len(drift["alerts"])))
    console.print(table)
    return 0 if verify.ok else 1


def _cmd_generate(args: argparse.Namespace) -> int:
    calls, labels = generate_dataset(args.count, seed=args.seed, split=args.split)
    write_dataset(calls, labels, Path(args.out_calls), Path(args.out_labels))
    Console().print(f"Generated {len(calls)} {args.split} calls -> {args.out_calls}")
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    res = verify_chain(Path(args.audit_dir))
    console = Console()
    if res.ok:
        console.print(
            f"[green]Audit verified OK[/green]: {res.total_records} records across "
            f"{res.shard_count} shards, root={res.global_merkle_root[:16]}..."
        )
        return 0
    console.print(f"[red]Audit verification FAILED[/red]: {len(res.errors)} errors")
    for err in res.errors[:10]:
        console.print(f"  - {err}")
    return 1


def _cmd_report(args: argparse.Namespace) -> int:
    calls = _load_calls_list(Path(args.calls))
    verdicts = _load_verdicts_list(Path(args.verdicts))
    labels = _load_labels_map(Path(args.labels))
    calls_map = {c.call_id: c for c in calls}
    verify = verify_chain(Path(args.audit_dir))
    drift = analyze_drift(verdicts, calls_map)
    review = sample_review_queue(verdicts, calls_map)
    fnr = estimate_false_negative_rate(review, labels)
    heldout_eval = evaluate_predictions(verdicts, labels)
    ablations = compute_ablations(calls[:2000], labels, verdicts[:2000])
    metrics = {
        "engine_version": __version__,
        "rules_hash": verdicts[0].rules_hash if verdicts else "",
        "summary": {"total_calls": len(verdicts)},
        "performance": {"throughput_calls_per_sec": 0.0, "latency_ms": compute_latency_stats(())},
        "dev": {"sample_count": 0, **heldout_eval},
        "heldout": heldout_eval,
        "ablations": ablations,
        "monitoring": {"drift": drift, "fnr_estimate": fnr},
        "audit_verification": {
            "ok": verify.ok,
            "total_records": verify.total_records,
            "shard_count": verify.shard_count,
            "global_merkle_root": verify.global_merkle_root,
        },
        "environment": get_system_info(),
    }
    write_reports(metrics, Path(args.out))
    Console().print(f"Wrote metrics.json and report.html -> {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser."""
    parser = argparse.ArgumentParser(prog="yubi-voice-audit")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")

    p_gen = sub.add_parser("generate", help="Generate deterministic DEV or HELD-OUT calls")
    p_gen.add_argument("--split", choices=("dev", "heldout"), default="heldout")
    p_gen.add_argument("--count", type=int, default=1000)
    p_gen.add_argument("--seed", type=int, default=9999)
    p_gen.add_argument("--out-calls", default="artifacts/calls.jsonl")
    p_gen.add_argument("--out-labels", default="artifacts/labels.jsonl")

    p_run = sub.add_parser("run", help="Run full offline audit pipeline + reports")
    p_run.add_argument("--input", default=None)
    p_run.add_argument("--labels", default=None)
    p_run.add_argument("--sample-size", type=int, default=10000)
    p_run.add_argument("--dev-size", type=int, default=2000)
    p_run.add_argument("--workers", type=int, default=None)
    p_run.add_argument("--out", default="artifacts")

    p_bench = sub.add_parser("benchmark", help="Run 100k-call scale benchmark")
    p_bench.add_argument("--calls", type=int, default=100000)
    p_bench.add_argument("--dev-size", type=int, default=5000)
    p_bench.add_argument("--workers", type=int, default=None)
    p_bench.add_argument("--out", default="artifacts/benchmark")

    p_ver = sub.add_parser("verify-audit", help="Verify hash chain and Merkle manifest")
    p_ver.add_argument("--audit-dir", required=True)

    p_rep = sub.add_parser("report", help="Render metrics.json and report.html from existing output")
    p_rep.add_argument("--calls", required=True)
    p_rep.add_argument("--labels", required=True)
    p_rep.add_argument("--verdicts", required=True)
    p_rep.add_argument("--audit-dir", required=True)
    p_rep.add_argument("--out", default="artifacts")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch CLI subcommands."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "generate":
        return _cmd_generate(args)
    if args.command == "verify-audit":
        return _cmd_verify_audit(args)
    if args.command == "run":
        return _run_full_eval(
            sample_size=args.sample_size,
            dev_size=args.dev_size,
            workers=args.workers,
            out_dir=Path(args.out),
            input_path=Path(args.input) if args.input else None,
            labels_path=Path(args.labels) if args.labels else None,
        )
    if args.command == "benchmark":
        return _run_full_eval(
            sample_size=args.calls,
            dev_size=args.dev_size,
            workers=args.workers,
            out_dir=Path(args.out),
            title="Yubi Voice Audit 100k Scale Benchmark",
        )
    if args.command == "report":
        return _cmd_report(args)
    return 0
