"""Render metrics.json and Jinja2 report.html artifacts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import orjson
from jinja2 import Environment, FileSystemLoader, select_autoescape

_TEMPLATE_DIR = Path(__file__).resolve().parent


def write_reports(metrics: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    """Write metrics.json and rendered report.html to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    metrics_path = out_dir / "metrics.json"
    report_path = out_dir / "report.html"

    metrics_path.write_bytes(
        orjson.dumps(metrics, option=orjson.OPT_INDENT_2 | orjson.OPT_SORT_KEYS)
    )
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = env.get_template("template.html.j2")
    html = template.render(metrics=metrics)
    report_path.write_text(html, encoding="utf-8")
    return metrics_path, report_path
