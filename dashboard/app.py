"""
Professional Web Dashboard for AI-Assisted Penetration Testing Orchestrator.

Serves a dark-mode security operations console backed by real backend APIs:
  - Saved assessment reports (`reports/*.json`)
  - Live scan launcher (built-in safe mock testbed or authorized custom target)
  - Real-time wave telemetry logs
  - Full-body SHA-256 evidence viewer & Kali Linux verification commands
  - Regression audit runner (`SecurityRegressionEngine`)
  - Dual-mode benchmark viewer (heuristic + simulated-LLM HTTP transport)

Security controls:
  - Binds to 127.0.0.1 by default
  - Strict CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Referrer-Policy
  - Canonical path confinement (`is_relative_to`) on report reads
  - Explicit HTML escaping in all client-side rendering (no DOM XSS)
"""

import asyncio
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from core.llm_brain import AIBrain
from core.orchestrator import VAPTOrchestrator
from core.regression_engine import SecurityRegressionEngine
from core.schemas import AssessmentReport, TargetScope

ROOT_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = (ROOT_DIR / "reports").resolve()
BENCHMARK_DIR = (ROOT_DIR / "benchmark").resolve()
SAFE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9._-]+\.json$")


class ScanRequest(BaseModel):
    target_url: str = Field(default="http://127.0.0.1:8877")
    use_mock_target: bool = Field(default=True)
    safe_mode: bool = Field(default=True)
    scan_mode: str = Field(default="")
    concurrency: int = Field(default=5, ge=1, le=25)
    max_requests_budget: Optional[int] = Field(default=None, ge=1, le=50000)
    requests_per_second: Optional[float] = Field(default=None, gt=0, le=500)


class RegressionRequest(BaseModel):
    target_override: Optional[str] = Field(default=None)


def _safe_report_path(filename: str) -> Path:
    if not SAFE_FILENAME_RE.match(filename):
        raise HTTPException(status_code=400, detail="Invalid report filename.")
    candidate = (REPORTS_DIR / filename).resolve()
    if not candidate.is_relative_to(REPORTS_DIR) or not candidate.is_file():
        raise HTTPException(status_code=404, detail="Report not found.")
    return candidate


def _load_json_safe(path: Path) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def create_dashboard_app(reports_dir: Optional[Path] = None) -> FastAPI:
    app = FastAPI(title="AI VAPT Orchestrator Dashboard", docs_url="/api/docs", redoc_url=None)
    active_reports_dir = (reports_dir or REPORTS_DIR).resolve()
    active_reports_dir.mkdir(parents=True, exist_ok=True)
    scan_jobs: Dict[str, Dict[str, Any]] = {}

    def resolve_report(filename: str) -> Path:
        if not SAFE_FILENAME_RE.match(filename):
            raise HTTPException(status_code=400, detail="Invalid report filename.")
        candidate = (active_reports_dir / filename).resolve()
        if not candidate.is_relative_to(active_reports_dir) or not candidate.is_file():
            raise HTTPException(status_code=404, detail="Report not found.")
        return candidate

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'self';"
        )
        return resp

    @app.get("/api/health")
    def health():
        brain = AIBrain()
        report_files = sorted(active_reports_dir.glob("vapt_report_*.json"))
        return {
            "status": "ok",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "reports_count": len(report_files),
            "llm": {
                "configured_provider": brain.provider,
                "llm_configured": brain.is_llm_configured(),
                "model": brain.model if brain.is_llm_configured() else None,
                "redact_before_llm": brain.redact_before_llm,
            },
        }

    @app.get("/api/reports")
    def list_reports():
        items: List[Dict[str, Any]] = []
        files = sorted(active_reports_dir.glob("vapt_report_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files:
            data = _load_json_safe(p)
            if not data or "summary" not in data:
                continue
            ai_sum = data.get("ai_runtime_summary") or {}
            items.append({
                "filename": p.name,
                "report_id": data.get("report_id", p.stem),
                "generated_at": data.get("generated_at"),
                "target_url": (data.get("target") or {}).get("target_url", "unknown"),
                "summary": data.get("summary"),
                "scan_profile": (data.get("target") or {}).get("scan_mode") or ("safe" if (data.get("target") or {}).get("safe_mode", True) else "deep"),
                "reasoning_mode": ai_sum.get("active_mode", "heuristic"),
                "provider": ai_sum.get("configured_provider", "heuristic"),
                "redactions_applied": ai_sum.get("redactions_applied", 0),
            })
        return {"reports": items}

    @app.get("/api/reports/{filename}")
    def get_report(filename: str):
        path = resolve_report(filename)
        data = _load_json_safe(path)
        if data is None:
            raise HTTPException(status_code=500, detail="Failed to parse report JSON.")
        return data

    @app.get("/api/benchmarks")
    def get_benchmarks():
        pipeline_rep = _load_json_safe(BENCHMARK_DIR / "pipeline_evaluation_report.json")
        corpus_rep = _load_json_safe(BENCHMARK_DIR / "evaluation_report.json")
        return {
            "pipeline_benchmark": pipeline_rep,
            "synthetic_corpus_benchmark": corpus_rep,
        }

    @app.get("/api/ledger")
    def get_ledger_scans():
        from core.persistence import AuditLedger
        db_path = active_reports_dir / "vapt_ledger.sqlite3"
        if not db_path.is_file():
            return {"ledger_exists": False, "scans": []}
        ledger = AuditLedger(str(db_path))
        return {"ledger_exists": True, "scans": ledger.list_scans(limit=50)}

    @app.get("/api/ledger/verify/{report_id}/{finding_id}")
    def verify_ledger_hash(report_id: str, finding_id: str, proof_hash: str = ""):
        from core.persistence import AuditLedger
        db_path = active_reports_dir / "vapt_ledger.sqlite3"
        if not db_path.is_file():
            return {"verified": False, "reason": "No SQLite ledger found (run an Intensive scan first)."}
        if not proof_hash or len(proof_hash) != 64:
            return {"verified": False, "reason": "Invalid or missing 64-char SHA-256 proof_hash."}
        ledger = AuditLedger(str(db_path))
        ok = ledger.verify_offline_proof_hash(report_id, finding_id, proof_hash)
        return {"verified": ok, "report_id": report_id, "finding_id": finding_id}

    @app.post("/api/scan")
    async def launch_scan(req: ScanRequest):
        job_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
        target_url = "http://127.0.0.1:8877" if req.use_mock_target else req.target_url.strip()
        if not req.use_mock_target and not (target_url.startswith("http://") or target_url.startswith("https://")):
            raise HTTPException(status_code=400, detail="target_url must start with http:// or https://")

        job: Dict[str, Any] = {
            "job_id": job_id,
            "status": "running",
            "target_url": target_url,
            "use_mock_target": req.use_mock_target,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None,
            "events": [],
            "report_filename": None,
            "summary": None,
            "error": None,
        }
        scan_jobs[job_id] = job

        async def _execute_job():
            try:
                transport = None
                if req.use_mock_target:
                    from mock_target.app import app as mock_app
                    transport = httpx.ASGITransport(app=mock_app)

                selected_mode = req.scan_mode.strip().lower() if req.scan_mode else ("safe" if req.safe_mode else "deep")
                if selected_mode not in ("safe", "deep", "intensive"):
                    selected_mode = "safe"
                scope = TargetScope(
                    target_url=target_url,
                    safe_mode=(selected_mode == "safe"),
                    scan_mode=selected_mode,
                    concurrency_limit=req.concurrency,
                    max_requests_budget=req.max_requests_budget,
                    requests_per_second=req.requests_per_second,
                )

                def _cb(wave: str, msg: str, data: Dict[str, Any]):
                    job["events"].append({
                        "wave": wave,
                        "message": msg,
                        "ts": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                    })

                orch = VAPTOrchestrator(
                    scope=scope,
                    event_callback=_cb,
                    transport=transport,
                    report_output_dir=str(active_reports_dir),
                )
                report = await orch.run()
                job["status"] = "completed"
                job["finished_at"] = datetime.now(timezone.utc).isoformat()
                job["report_filename"] = f"{report.report_id.lower().replace('-', '_')}.json"
                job["summary"] = report.summary.model_dump()
                job["ai_runtime_summary"] = report.ai_runtime_summary
            except Exception as exc:
                job["status"] = "failed"
                job["finished_at"] = datetime.now(timezone.utc).isoformat()
                job["error"] = f"{type(exc).__name__}: {exc}"

        asyncio.create_task(_execute_job())
        return {"job_id": job_id, "status": "running", "target_url": target_url}

    @app.get("/api/scans/{job_id}")
    def get_scan_job(job_id: str):
        job = scan_jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Scan job not found.")
        return job

    @app.post("/api/regression/{filename}")
    async def run_regression(filename: str, req: RegressionRequest):
        path = resolve_report(filename)
        data = _load_json_safe(path)
        if data is None:
            raise HTTPException(status_code=500, detail="Invalid report JSON.")
        report_obj = AssessmentReport.model_validate(data)
        engine = SecurityRegressionEngine()
        audit = await engine.run_regression_audit(
            report_obj.findings,
            target_override=(req.target_override.strip() if req.target_override else None),
        )
        out_file = active_reports_dir / f"{audit.audit_id.lower().replace('-', '_')}.json"
        out_file.write_text(json.dumps(audit.to_dict(), indent=2), encoding="utf-8")
        return audit.to_dict()

    @app.get("/", response_class=HTMLResponse)
    def index():
        return HTMLResponse(_DASHBOARD_HTML)

    return app


_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>AI VAPT Orchestrator — Security Console</title>
<style>
  :root {
    --bg: #070b14;
    --panel: #0f172a;
    --panel-2: #111c33;
    --border: #1e293b;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #22c55e;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    min-height: 100vh;
  }
  .layout { display: grid; grid-template-columns: 260px 1fr; min-height: 100vh; }
  aside {
    background: #090f1d;
    border-right: 1px solid var(--border);
    padding: 20px 16px;
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  .brand { font-weight: 800; font-size: 16px; letter-spacing: 0.3px; color: #fff; }
  .brand span { color: var(--accent); }
  .brand small { display: block; font-weight: 400; font-size: 11px; color: var(--muted); margin-top: 2px; }
  nav { display: flex; flex-direction: column; gap: 6px; }
  nav button {
    all: unset;
    cursor: pointer;
    padding: 10px 12px;
    border-radius: 8px;
    color: var(--muted);
    font-size: 14px;
    font-weight: 600;
    transition: background 0.15s, color 0.15s;
  }
  nav button:hover, nav button.active { background: rgba(56,189,248,0.12); color: var(--accent); }
  .env-card {
    margin-top: auto;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
    font-size: 12px;
    color: var(--muted);
  }
  .env-card strong { color: #fff; }
  main { padding: 26px 32px; overflow-y: auto; max-width: 1400px; }
  .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 22px; gap: 12px; flex-wrap: wrap; }
  .header h1 { font-size: 22px; color: #fff; }
  .header p { font-size: 13px; color: var(--muted); }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 22px; }
  .kpi {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
  }
  .kpi .val { font-size: 26px; font-weight: 800; color: #fff; }
  .kpi .lbl { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px;
    margin-bottom: 18px;
  }
  .card h2 { font-size: 16px; color: #fff; margin-bottom: 12px; }
  .table-wrap { width: 100%; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; min-width: 680px; }
  th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.4px; }
  tr:hover td { background: rgba(255,255,255,0.02); }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.3px;
  }
  .b-CRITICAL { background: rgba(239,68,68,0.18); color: #f87171; }
  .b-HIGH { background: rgba(249,115,22,0.18); color: #fb923c; }
  .b-MEDIUM { background: rgba(234,179,8,0.18); color: #facc15; }
  .b-LOW { background: rgba(34,197,94,0.18); color: #4ade80; }
  .b-INFO { background: rgba(56,189,248,0.18); color: #38bdf8; }
  .btn {
    background: var(--accent);
    color: #06101d;
    border: none;
    border-radius: 8px;
    padding: 8px 14px;
    font-weight: 700;
    font-size: 13px;
    cursor: pointer;
  }
  .btn:hover { opacity: 0.9; }
  .btn-ghost {
    background: transparent;
    color: var(--accent);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .btn-ghost:hover { border-color: var(--accent); }
  input[type="text"], input[type="number"] {
    background: #060b16;
    border: 1px solid var(--border);
    color: var(--text);
    padding: 9px 12px;
    border-radius: 8px;
    font-size: 13px;
    width: 100%;
  }
  .form-row { display: grid; grid-template-columns: 1fr auto; gap: 10px; align-items: center; margin-bottom: 12px; }
  .log-box {
    background: #040812;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    font-family: Consolas, Menlo, monospace;
    font-size: 12px;
    max-height: 280px;
    overflow-y: auto;
    white-space: pre-wrap;
    color: #cbd5e1;
  }
  .finding-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px;
    margin-bottom: 12px;
  }
  .finding-card pre {
    background: #040812;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px;
    margin-top: 8px;
    font-size: 12px;
    overflow-x: auto;
    color: #a5b4fc;
  }
  .muted { color: var(--muted); font-size: 12px; }
  .hidden { display: none !important; }
  .bar-row { display: flex; align-items: center; gap: 10px; margin: 6px 0; font-size: 12px; }
  .bar-track { flex: 1; height: 8px; background: #0a1224; border-radius: 99px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 99px; }
  @media (max-width: 820px) {
    .layout { grid-template-columns: 1fr; }
    aside { border-right: none; border-bottom: 1px solid var(--border); }
  }
</style>
</head>
<body>
<div class="layout">
  <aside>
    <div class="brand">
      AI <span>VAPT</span> Console
      <small>by Harshit Nigam</small>
    </div>
    <nav>
      <button class="active" data-tab="overview">Overview & Reports</button>
      <button data-tab="scan">Run Live Scan</button>
      <button data-tab="benchmarks">Benchmarks</button>
      <button data-tab="detail">Finding Inspector</button>
    </nav>
    <div class="env-card" id="env-status">Loading runtime status…</div>
  </aside>

  <main>
    <!-- OVERVIEW -->
    <section id="tab-overview">
      <div class="header">
        <div>
          <h1>Security Assessment Dashboard</h1>
          <p>Live metrics backed strictly by saved JSON reports &amp; pipeline benchmarks.</p>
        </div>
        <button class="btn" onclick="openTab('scan')">+ New Scan</button>
      </div>

      <div class="kpi-grid" id="overview-kpis"></div>

      <div class="card">
        <h2>Saved Assessment Reports</h2>
        <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Report ID</th>
              <th>Target</th>
              <th>Profile</th>
              <th>Findings</th>
              <th>Mean CVSS</th>
              <th>Coverage</th>
              <th>Mode</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody id="reports-tbody"><tr><td colspan="8" class="muted">Loading…</td></tr></tbody>
        </table>
        </div>
      </div>
    </section>

    <!-- SCAN LAUNCHER -->
    <section id="tab-scan" class="hidden">
      <div class="header">
        <div>
          <h1>Launch Assessment Pipeline</h1>
          <p>Execute the 5-wave orchestrator against the built-in testbed or an authorized target.</p>
        </div>
      </div>

      <div class="card">
        <div style="margin-bottom:12px;">
          <label style="font-size:13px; display:flex; align-items:center; gap:8px; cursor:pointer;">
            <input type="checkbox" id="use-mock" checked onchange="toggleTargetInput()" />
            Use built-in safe mock testbed (<code>mock_target.app</code>)
          </label>
        </div>
        <div style="margin-bottom:12px; display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
          <label style="font-size:13px; color:var(--muted);">Scan Profile:</label>
          <select id="scan-profile" onchange="updateProfileNote()" style="background:#060b16; border:1px solid var(--border); color:var(--text); padding:7px 12px; border-radius:8px; font-size:13px;">
            <option value="safe" selected>Safe / Normal (light baseline, 50 URL crawl, 10 params)</option>
            <option value="deep">Deep / Aggressive (150 URLs, 40 JS bundles, 25 params, CRLF, Host Header, Verb Tampering, multi-cloud SSRF, extra dotfiles/backups)</option>
            <option value="intensive">Intensive / Autonomous — 3rd Mode (250 URLs, 60 JS, 40 params, closed-loop planner, Dual Graph, SQLite Ledger, Budget Governor, proxy/path bypass, heapdump HEAD)</option>
          </select>
        </div>
        <div id="deep-warning" class="hidden" style="margin-bottom:12px; padding:10px 12px; border-radius:8px; background:rgba(249,115,22,0.12); border:1px solid rgba(249,115,22,0.4); color:#fdba74; font-size:12px;">
          <strong>Extended Mode enabled:</strong> Sends high-coverage multi-vector probes (still non-destructive — no DoS, deletion, or brute force). Intensive mode also enables closed-loop follow-up rounds, dual asset/exploration graph, request budget governor, and SQLite audit ledger. Only run against authorized targets.
        </div>
        <div class="form-row">
          <input type="text" id="target-url" value="http://127.0.0.1:8877" disabled placeholder="https://authorized-target.example.com" />
          <button class="btn" id="start-scan-btn" onclick="startScan()">Start 5-Wave Scan</button>
        </div>
        <div class="muted" id="scan-status">Ready. Only scan systems you have written authorization to test.</div>
      </div>

      <div class="card">
        <h2>Live Wave Telemetry</h2>
        <div class="log-box" id="scan-logs">No active scan.</div>
      </div>
    </section>

    <!-- BENCHMARKS -->
    <section id="tab-benchmarks" class="hidden">
      <div class="header">
        <div>
          <h1>Benchmark Evaluations</h1>
          <p>Real controlled harness results — external live-target accuracy is not yet measured.</p>
        </div>
      </div>
      <div id="benchmark-content" class="card"><span class="muted">Loading benchmark artifacts…</span></div>
    </section>

    <!-- FINDING INSPECTOR -->
    <section id="tab-detail" class="hidden">
      <div class="header">
        <div>
          <h1 id="detail-title">Select a report from Overview</h1>
          <p id="detail-sub" class="muted">Full SHA-256 body digests, curl reproductions &amp; Kali Linux verification.</p>
        </div>
        <div style="display:flex; gap:8px;">
          <button class="btn-ghost" id="btn-run-reg" onclick="runRegressionForActive()">Run Regression Check</button>
          <button class="btn-ghost" onclick="openTab('overview')">Back</button>
        </div>
      </div>
      <div id="detail-meta" class="card hidden"></div>
      <div id="detail-findings"></div>
    </section>
  </main>
</div>

<script>
let activeReportFilename = null;
let pollTimer = null;

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, s => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[s]));
}

function openTab(tab) {
  document.querySelectorAll("nav button").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
  ["overview", "scan", "benchmarks", "detail"].forEach(t => {
    document.getElementById("tab-" + t).classList.toggle("hidden", t !== tab);
  });
  if (tab === "overview") loadReports();
  if (tab === "benchmarks") loadBenchmarks();
}

document.querySelectorAll("nav button").forEach(btn => {
  btn.addEventListener("click", () => openTab(btn.dataset.tab));
});

function toggleTargetInput() {
  document.getElementById("target-url").disabled = document.getElementById("use-mock").checked;
}

function updateProfileNote() {
  const isExtended = document.getElementById("scan-profile").value !== "safe";
  document.getElementById("deep-warning").classList.toggle("hidden", !isExtended);
}

async function loadHealth() {
  const res = await fetch("/api/health");
  const d = await res.json();
  const mode = d.llm.llm_configured ? `LLM (${d.llm.configured_provider})` : "heuristic (default)";
  document.getElementById("env-status").innerHTML = `
    <div><strong>Runtime</strong></div>
    <div>Mode: <code>${esc(mode)}</code></div>
    <div>Redaction: <strong>${d.llm.redact_before_llm ? "ON" : "OFF"}</strong></div>
    <div>Reports: <strong>${esc(d.reports_count)}</strong></div>
  `;
}

async function loadReports() {
  const res = await fetch("/api/reports");
  const d = await res.json();
  const reports = d.reports || [];
  let totalCrit = 0, totalHigh = 0, totalFindings = 0, avgCov = 0;
  reports.forEach(r => {
    const s = r.summary || {};
    totalCrit += s.critical_count || 0;
    totalHigh += s.high_count || 0;
    totalFindings += s.total_findings || 0;
    avgCov += s.coverage_rate || 0;
  });
  avgCov = reports.length ? (avgCov / reports.length).toFixed(1) : "0.0";

  document.getElementById("overview-kpis").innerHTML = `
    <div class="kpi"><div class="val">${reports.length}</div><div class="lbl">Saved Reports</div></div>
    <div class="kpi"><div class="val">${totalFindings}</div><div class="lbl">Verified Findings</div></div>
    <div class="kpi"><div class="val" style="color:var(--crit)">${totalCrit}</div><div class="lbl">Critical Severity</div></div>
    <div class="kpi"><div class="val" style="color:var(--high)">${totalHigh}</div><div class="lbl">High Severity</div></div>
    <div class="kpi"><div class="val" style="color:var(--accent)">${avgCov}%</div><div class="lbl">Avg Surface Coverage</div></div>
  `;

  const tbody = document.getElementById("reports-tbody");
  if (!reports.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="muted">No saved reports yet. Launch a scan to generate one.</td></tr>';
    return;
  }
  tbody.innerHTML = reports.map(r => {
    const s = r.summary || {};
    const prof = (r.scan_profile || "safe").toUpperCase();
    const profCls = prof === "INTENSIVE" ? "b-CRITICAL" : (prof === "DEEP" ? "b-HIGH" : "b-INFO");
    return `<tr>
      <td><code>${esc(r.report_id)}</code></td>
      <td>${esc(r.target_url)}</td>
      <td><span class="badge ${profCls}">${esc(prof)}</span></td>
      <td><span class="badge b-CRITICAL">${s.critical_count||0}C</span> <span class="badge b-HIGH">${s.high_count||0}H</span> <span class="badge b-MEDIUM">${s.medium_count||0}M</span></td>
      <td>${esc(s.mean_cvss ?? 0)}</td>
      <td>${esc(s.coverage_rate ?? 0)}%</td>
      <td><code>${esc(r.reasoning_mode)}</code></td>
      <td><button class="btn-ghost" onclick="inspectReport('${esc(r.filename)}')">Inspect</button></td>
    </tr>`;
  }).join("");
}

async function inspectReport(filename) {
  activeReportFilename = filename;
  const res = await fetch("/api/reports/" + encodeURIComponent(filename));
  const r = await res.json();
  openTab("detail");
  document.getElementById("detail-title").textContent = r.report_id || filename;
  document.getElementById("detail-sub").textContent = `${r.target?.target_url || ""} • Coverage ${r.summary?.coverage_rate ?? 0}% • Mode: ${r.ai_runtime_summary?.active_mode || "heuristic"}`;

  const meta = document.getElementById("detail-meta");
  meta.classList.remove("hidden");
  const ex = r.exploration_summary;
  meta.innerHTML = `
    <h2>Evidence &amp; Runtime Summary</h2>
    <div class="muted">Provider: <code>${esc(r.ai_runtime_summary?.configured_provider || "heuristic")}</code> |
      LLM Successes: <strong>${esc(r.ai_runtime_summary?.llm_successes ?? 0)}</strong> |
      Fallbacks: <strong>${esc(r.ai_runtime_summary?.llm_fallbacks ?? 0)}</strong> |
      Outbound Redactions: <strong>${esc(r.ai_runtime_summary?.redactions_applied ?? 0)}</strong>
    </div>
    ${ex ? `<div class="muted" style="margin-top:6px;">
      <strong>Exploration Graph:</strong> ${esc(ex.asset_nodes_count ?? 0)} asset nodes •
      ${esc(ex.exploration_steps_count ?? 0)} steps •
      ${esc(ex.planner_rounds_executed ?? 0)} rounds •
      ${esc(ex.follow_up_steps_spawned ?? 0)} clue-driven follow-ups •
      Requests used: <strong>${esc(ex.governor?.requests_sent ?? "—")}/${esc(ex.governor?.max_requests_budget ?? "∞")}</strong>
    </div>
    ${ex.differential_triage ? `<div class="muted" style="margin-top:6px;">
      <strong>Differential Cross-Verifier:</strong>
      Confirmed: <strong>${esc(ex.differential_triage.differentially_confirmed ?? 0)}</strong> •
      Auto-suppressed FPs: <strong style="color:${(ex.differential_triage.suppressed_false_positives||0)>0 ? '#4ade80' : '#94a3b8'}">${esc(ex.differential_triage.suppressed_false_positives ?? 0)}</strong> •
      Reviewed: <strong>${esc(ex.differential_triage.candidates_reviewed ?? 0)}</strong>
    </div>` : ""}
    ${renderAttackChains(ex.attack_chains)}
    ${renderExplorationSvg(ex)}
    ${(ex.exploration_steps || []).length ? `<details style="margin-top:10px;"><summary class="muted" style="cursor:pointer;">View Autonomous Planner Timeline (${ex.exploration_steps.length} steps)</summary>
      <div class="table-wrap" style="margin-top:8px;"><table><thead><tr><th>Step</th><th>Round</th><th>Agent</th><th>Intent</th><th>Reason</th><th>Outcome</th></tr></thead><tbody>
      ${ex.exploration_steps.map(s => `<tr><td><code>${esc(s.step_id)}</code></td><td>${esc(s.round)}</td><td><code>${esc(s.agent)}</code></td><td><code>${esc(s.intent)}</code></td><td>${esc(s.reason)}</td><td>${esc(s.outcome)}</td></tr>`).join("")}
      </tbody></table></div></details>` : ""}` : ""}
  `;

  const findings = r.findings || [];
  const repId = r.report_id || "";
  document.getElementById("detail-findings").innerHTML = findings.length ? findings.map(f => {
    const ev = f.evidence || {};
    const fId = f.finding_id || "";
    const pHash = ev.proof_hash || "";
    return `<div class="finding-card">
      <div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap; align-items:center;">
        <div><span class="badge b-${esc(f.severity)}">${esc(f.severity)}</span> <strong>${esc(f.title)}</strong></div>
        <div class="muted">CVSS <strong>${esc(f.cvss?.base_score ?? "—")}</strong> • <code>${esc(f.cwe_id)}</code> • Mode: <code>${esc(f.reasoning_mode || "heuristic")}</code></div>
      </div>
      <div class="muted" style="margin-top:6px;">${esc(f.http_method)} <code>${esc(f.affected_url)}</code> (param: <code>${esc(f.affected_parameter || "—")}</code>)</div>
      <p style="font-size:13px; margin-top:8px;">${esc(f.plain_english_summary || f.description)}</p>
      <div class="muted" style="margin-top:8px;">
        Proof SHA-256: <code>${esc(pHash || "—")}</code>
        ${pHash ? ` <button class="btn-ghost" onclick="verifyLedger('${esc(repId)}','${esc(fId)}','${esc(pHash)}',this)">Verify in Ledger</button>` : ""}<br/>
        Full Response Body SHA-256 (${esc(ev.response_body_length ?? 0)} chars${ev.response_body_truncated ? ", preview truncated" : ""}): <code>${esc(ev.response_body_sha256 || "legacy")}</code>
      </div>
      ${ev.curl_reproduction ? `<pre>${esc(ev.curl_reproduction)}</pre>` : ""}
      ${f.kali_manual_verification ? `<details style="margin-top:8px;"><summary class="muted" style="cursor:pointer;">Kali Linux Manual Verification</summary><pre>${esc(f.kali_manual_verification)}</pre></details>` : ""}
    </div>`;
  }).join("") : '<div class="card muted">No verified findings in this report.</div>';
}

async function verifyLedger(reportId, findingId, proofHash, btn) {
  btn.textContent = "Checking…";
  const res = await fetch(`/api/ledger/verify/${encodeURIComponent(reportId)}/${encodeURIComponent(findingId)}?proof_hash=${encodeURIComponent(proofHash)}`);
  const d = await res.json();
  btn.textContent = d.verified ? "Ledger Match" : "Not in Ledger";
  btn.style.color = d.verified ? "#4ade80" : "#facc15";
}

function renderAttackChains(chains) {
  if (!Array.isArray(chains) || !chains.length) return "";
  return `<div style="margin-top:12px;">
    <strong style="font-size:13px;color:#fff;">Correlated Attack Chains (${chains.length})</strong>
    ${chains.map(c => `<div style="margin-top:8px;padding:10px 12px;border-radius:8px;background:rgba(239,68,68,0.08);border:1px solid rgba(239,68,68,0.3);font-size:12px;">
      <div><span class="badge b-${esc(c.severity)}">${esc(c.severity)}</span> <strong>${esc(c.title)}</strong></div>
      <div class="muted" style="margin-top:4px;">${esc(c.summary)}</div>
      <div style="margin-top:4px;color:#86efac;"><strong>Break Chain:</strong> ${esc(c.defensive_breakpoint)}</div>
    </div>`).join("")}
  </div>`;
}

function renderExplorationSvg(ex) {
  const steps = (ex && Array.isArray(ex.exploration_steps)) ? ex.exploration_steps.slice(0, 14) : [];
  if (!steps.length) return "";
  const w = 780, rowH = 28, h = Math.max(120, 44 + steps.length * rowH);
  const cxRoot = 110, cyRoot = Math.floor(h / 2);
  let edges = "", nodes = "";
  steps.forEach((s, i) => {
    const y = 30 + i * rowH;
    const x = s.parent_step_id ? 390 : 250;
    const fill = (s.findings_count || 0) > 0 ? "#ef4444" : "#38bdf8";
    edges += `<line x1="${cxRoot}" y1="${cyRoot}" x2="${x}" y2="${y}" stroke="#1e293b" stroke-width="1.5"/>`;
    nodes += `<circle cx="${x}" cy="${y}" r="6" fill="${fill}"/>`;
    nodes += `<text x="${x + 12}" y="${y + 4}" fill="#cbd5e1" font-size="11" font-family="Consolas,monospace">${esc(s.step_id)} R${esc(s.round)} ${esc(s.agent)}: ${esc(s.intent)} (${esc(s.outcome)})</text>`;
  });
  return `<details style="margin-top:10px;"><summary class="muted" style="cursor:pointer;">Visual Exploration Graph (${steps.length} nodes shown)</summary>
    <div style="overflow-x:auto;margin-top:8px;background:#040812;border:1px solid var(--border);border-radius:8px;padding:8px;">
      <svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" xmlns="http://www.w3.org/2000/svg">
        ${edges}
        <circle cx="${cxRoot}" cy="${cyRoot}" r="14" fill="#818cf8"/>
        <text x="${cxRoot}" y="${cyRoot + 4}" fill="#06101d" font-size="9" font-weight="700" text-anchor="middle">HOST</text>
        ${nodes}
      </svg>
    </div></details>`;
}

async function runRegressionForActive() {
  if (!activeReportFilename) return;
  const meta = document.getElementById("detail-meta");
  meta.innerHTML += '<div class="muted" style="margin-top:8px;">Running regression replay…</div>';
  const res = await fetch("/api/regression/" + encodeURIComponent(activeReportFilename), {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({})
  });
  const d = await res.json();
  meta.innerHTML += `<div style="margin-top:10px; font-size:13px;">Regression complete — Fixed: <strong>${esc(d.remediated_count)}</strong> | Still Vulnerable: <strong>${esc(d.regressed_count)}</strong> | Inconclusive: <strong>${esc(d.inconclusive_count)}</strong> | Unreachable: <strong>${esc(d.unreachable_count)}</strong></div>`;
}

async function startScan() {
  const btn = document.getElementById("start-scan-btn");
  btn.disabled = true;
  const useMock = document.getElementById("use-mock").checked;
  const targetUrl = document.getElementById("target-url").value.trim();
  const modeVal = document.getElementById("scan-profile").value;
  const concMap = {safe: 5, deep: 12, intensive: 16};
  const res = await fetch("/api/scan", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({use_mock_target: useMock, target_url: targetUrl, safe_mode: modeVal === "safe", scan_mode: modeVal, concurrency: concMap[modeVal] || 5})
  });
  const d = await res.json();
  if (!res.ok) {
    document.getElementById("scan-status").textContent = "Error: " + (d.detail || "Failed to start scan");
    btn.disabled = false;
    return;
  }
  document.getElementById("scan-status").textContent = `Running ${d.job_id} against ${d.target_url}…`;
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(async () => {
    const jr = await fetch("/api/scans/" + encodeURIComponent(d.job_id));
    const jd = await jr.json();
    document.getElementById("scan-logs").textContent = (jd.events || []).map(e => `[${e.ts}] [${e.wave}] ${e.message}`).join("\n");
    if (jd.status !== "running") {
      clearInterval(pollTimer);
      btn.disabled = false;
      loadHealth();
      if (jd.status === "completed") {
        document.getElementById("scan-status").innerHTML = `Completed! Report: <code>${esc(jd.report_filename)}</code> — <button class="btn-ghost" onclick="inspectReport('${esc(jd.report_filename)}')">Open Report</button>`;
      } else {
        document.getElementById("scan-status").textContent = "Failed: " + (jd.error || "Unknown error");
      }
    }
  }, 700);
}

function renderMetricBars(title, m, note) {
  if (!m) return "";
  const rows = [
    ["Precision", m.precision_percentage, "#22c55e"],
    ["Recall", m.recall_percentage, "#38bdf8"],
    ["Specificity", m.specificity_percentage, "#818cf8"],
    ["Accuracy", m.accuracy_percentage, "#f59e0b"],
  ];
  return `<div class="card">
    <h2>${esc(title)}</h2>
    <p class="muted" style="margin-bottom:10px;">${esc(note)}</p>
    <div class="muted" style="margin-bottom:10px;">TP=${esc(m.true_positives)} TN=${esc(m.true_negatives)} FP=${esc(m.false_positives)} FN=${esc(m.false_negatives)} (Total=${esc(m.total_cases)}) • F1=${esc(m.f1_score)}</div>
    ${rows.map(([lbl, v, col]) => `<div class="bar-row"><div style="width:90px">${lbl}</div><div class="bar-track"><div class="bar-fill" style="width:${esc(v)}%;background:${col}"></div></div><div style="width:52px;text-align:right">${esc(v)}%</div></div>`).join("")}
  </div>`;
}

async function loadBenchmarks() {
  const res = await fetch("/api/benchmarks");
  const d = await res.json();
  const pb = d.pipeline_benchmark;
  const cb = d.synthetic_corpus_benchmark;
  let html = "";
  if (pb) {
    html += renderMetricBars("E2E Pipeline Benchmark (Heuristic Mode)", pb.metrics, pb.benchmark_metadata?.scope_notice || "");
    if (pb.llm_mode_evaluation) {
      html += renderMetricBars("E2E Pipeline Benchmark (Simulated LLM HTTP Transport)", pb.llm_mode_evaluation.metrics, pb.llm_mode_evaluation.note || "");
    }
  }
  if (cb) {
    html += renderMetricBars("Legacy 30-Case Synthetic Unit Corpus", cb.metrics, cb.benchmark_metadata?.scope_notice || "");
  }
  document.getElementById("benchmark-content").outerHTML = `<div id="benchmark-content">${html || '<div class="card muted">No benchmark reports found.</div>'}</div>`;
}

loadHealth();
loadReports();
</script>
</body>
</html>
"""
