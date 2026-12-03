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
from yubi_voice_audit.pipeline.runner import run_pipeline
from yubi_voice_audit.schemas import CallRecord, GroundTruthLabel


def _load_calls_map(path: Path) -> dict[str, CallRecord]:
    out: dict[str, CallRecord] = {}
    for raw in path.read_bytes().splitlines():
        if raw.strip():
            c = CallRecord.model_validate(orjson.loads(raw))
            out[c.call_id] = c
    return out


def _load_labels_map(path: Path) -> dict[str, GroundTruthLabel]:
    out: dict[str, GroundTruthLabel] = {}
    for raw in path.read_bytes().splitlines():
        if raw.strip():
            lbl = GroundTruthLabel.model_validate(orjson.loads(raw))
            out[lbl.call_id] = lbl
    return out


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


def _cmd_run(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    calls_path = Path(args.input) if args.input else out_dir / "heldout_calls.jsonl"
    labels_path = Path(args.labels) if args.labels else out_dir / "heldout_labels.jsonl"

    if not args.input:
        calls, labels = generate_dataset(args.sample_size, seed=9999, split="heldout")
        write_dataset(calls, labels, calls_path, labels_path)

    res = run_pipeline(calls_path, out_dir, workers=args.workers)
    verify = verify_chain(res.audit_dir)
    calls_map = _load_calls_map(calls_path)
    drift = analyze_drift(res.verdicts, calls_map)
    review = sample_review_queue(res.verdicts, calls_map, out_path=out_dir / "review_queue.jsonl")
    fnr = (
        estimate_false_negative_rate(review, _load_labels_map(labels_path))
        if labels_path.exists()
        else {}
    )
    monitoring = {"drift": drift, "fnr_estimate": fnr, "audit_verified": verify.ok}
    (out_dir / "monitoring.json").write_bytes(
        orjson.dumps(monitoring, option=orjson.OPT_INDENT_2 | orjson.OPT_SORT_KEYS)
    )

    console = Console()
    table = Table(title="Yubi Voice Audit Run Summary")
    table.add_column("Metric")
    table.add_column("Value")
    counts = {"CLEAN": 0, "VIOLATION": 0, "NEEDS_REVIEW": 0}
    for v in res.verdicts:
        counts[v.status] += 1
    tput = len(res.verdicts) / max(res.elapsed_seconds, 1e-6)
    table.add_row("Calls Audited", str(len(res.verdicts)))
    table.add_row("CLEAN / VIOLATION / REVIEW", f"{counts['CLEAN']} / {counts['VIOLATION']} / {counts['NEEDS_REVIEW']}")
    table.add_row("Elapsed / Throughput", f"{res.elapsed_seconds:.2f}s ({tput:.1f} calls/s)")
    table.add_row("Audit Chain Verified", str(verify.ok))
    table.add_row("Drift Alerts", str(len(drift["alerts"])))
    console.print(table)
    return 0 if verify.ok else 1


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

    p_run = sub.add_parser("run", help="Run full offline audit pipeline")
    p_run.add_argument("--input", default=None)
    p_run.add_argument("--labels", default=None)
    p_run.add_argument("--sample-size", type=int, default=10000)
    p_run.add_argument("--workers", type=int, default=None)
    p_run.add_argument("--out", default="artifacts")

    p_ver = sub.add_parser("verify-audit", help="Verify hash chain and Merkle manifest")
    p_ver.add_argument("--audit-dir", required=True)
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
        return _cmd_run(args)
    return 0
