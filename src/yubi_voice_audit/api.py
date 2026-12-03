"""Optional FastAPI service and static inspection UI (outside make run critical path)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram, generate_latest

from yubi_voice_audit import __version__
from yubi_voice_audit.rules.registry import RuleRegistry
from yubi_voice_audit.schemas import CallRecord, Verdict
from yubi_voice_audit.verdict.aggregator import aggregate_verdict

_STATIC_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Yubi Voice Audit</title>
<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111}
textarea{width:100%;height:190px;font-family:monospace}button{padding:.5rem 1rem;cursor:pointer}
pre{background:#f5f5f5;padding:1rem;overflow:auto;border-radius:6px}</style></head>
<body><h1>Yubi Voice Agent Safety Auditor</h1>
<p>Submit a single CallRecord JSON payload to <code>POST /audit</code>:</p>
<textarea id="in">{}</textarea><br><br><button onclick="runAudit()">Audit Call</button>
<pre id="out">Ready.</pre>
<script>async function runAudit(){
const r=await fetch('/audit',{method:'POST',headers:{'Content-Type':'application/json'},
body:document.getElementById('in').value});
document.getElementById('out').textContent=JSON.stringify(await r.json(),null,2);}
</script></body></html>"""


def create_app(policy_path: Path | None = None) -> FastAPI:
    """Create a FastAPI app with isolated Prometheus registry and rule evaluator."""
    registry = RuleRegistry.from_yaml(policy_path)
    prom_reg = CollectorRegistry()
    calls_counter = Counter(
        "yubi_audit_calls_total",
        "Total audited voice calls",
        labelnames=("status",),
        registry=prom_reg,
    )
    latency_hist = Histogram(
        "yubi_audit_latency_seconds",
        "Per-call audit latency in seconds",
        registry=prom_reg,
    )

    app = FastAPI(title="Yubi Voice Agent Safety Auditor", version=__version__)

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return _STATIC_HTML

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "rules_hash": registry.rules_hash,
            "rules_loaded": len(registry.specs),
        }

    @app.post("/audit", response_model=Verdict)
    def audit_call(call: CallRecord) -> Verdict:
        with latency_hist.time():
            hits, errors = registry.evaluate(call)
            verdict = aggregate_verdict(call, hits, errors, registry.rules_hash)
        calls_counter.labels(status=verdict.status).inc()
        return verdict

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(content=generate_latest(prom_reg), media_type=CONTENT_TYPE_LATEST)

    return app
