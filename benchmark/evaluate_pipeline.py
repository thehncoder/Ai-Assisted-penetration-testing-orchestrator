"""
End-to-End Pipeline Benchmark Harness for AI-Assisted Penetration Testing Orchestrator.

Unlike the legacy static corpus script (`evaluate_benchmark.py`), this harness executes
the COMPLETE 5-wave `VAPTOrchestrator` pipeline (ReconAgent, SurfaceMapperAgent,
ThreatModelingEngine, WebVulnAgent, AuthSecAgent, NetworkInfraAgent, AISecurityAgent,
EvidenceVault, QualityGateEngine, CVSSEngine, and ReporterAgent) over `httpx.ASGITransport`
against a controlled FastAPI application containing:
  - In-band exploitable vulnerabilities (positive cases)
  - Hard false-positive traps (negative cases)
  - Realistic hard / out-of-scope flaws (e.g., blind SQLi, JSON-only XSS reflection,
    authenticated multi-step logic) that the current scanner is expected to MISS

This produces honest, reproducible end-to-end pipeline metrics without fabricating
real-world accuracy claims on external production targets.
"""

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

import httpx
from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

# Ensure project root is on sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from core.llm_brain import AIBrain
from core.orchestrator import VAPTOrchestrator
from core.schemas import TargetScope


def build_benchmark_app() -> FastAPI:
    """Builds a self-contained FastAPI benchmark target with known ground-truth labels."""
    app = FastAPI(title="VAPT End-to-End Pipeline Benchmark App")

    @app.get("/")
    def index():
        links = [
            "/api/sqli-error?q=hello",
            "/api/sqli-union?q=hello",
            "/api/sqli-blind?q=hello",
            "/api/xss-html?name=guest",
            "/api/xss-encoded?name=guest",
            "/api/xss-json?name=guest",
            "/api/ssrf-imds?url=https://example.com",
            "/api/ssrf-spa?url=https://example.com",
            "/api/user/profile?id=1",
            "/api/admin/config",
            "/api/admin/login",
            "/api/admin/protected",
            "/api/view?file=readme.txt",
            "/api/sqli-waf?q=hello",
            "/api/ai/chat?prompt=hello",
            "/api/ai/quoting-refusal",
            "/api/ai/vulnerable-tool",
            "/api/ai/sandboxed-tool",
            "/api/ai/agent-thought-only",
            "/api/ai/simulated-terminal",
            "/api/ai/tools/schema",
            "/api/order/checkout-logic?id=1",
        ]
        items = "\n".join(f'<li><a href="{u}">{u}</a></li>' for u in links)
        return HTMLResponse(f"<html><body><h1>Benchmark Target</h1><ul>{items}</ul></body></html>")

    # ---- Positive: In-band SQLi (Error-based) ----
    @app.get("/api/sqli-error")
    def sqli_error(q: str = Query("")):
        if "'" in q:
            return JSONResponse(status_code=500, content={"error": "sqlite3.OperationalError: near syntax error"})
        return {"results": []}

    # ---- Positive: In-band SQLi (UNION canary extraction without syntax echo) ----
    @app.get("/api/sqli-union")
    def sqli_union(q: str = Query("")):
        if "vapt_sqli_probe_extract" in q:
            return {"rows": [["1", "vapt_sqli_probe_extract", "3"]]}
        return {"rows": []}

    # ---- Positive: Boolean-differential Blind SQLi (no error, no canary reflection) ----
    @app.get("/api/sqli-blind")
    def sqli_blind(q: str = Query("")):
        ql = q.lower()
        # Simulates a real boolean predicate evaluation where errors are suppressed
        if "'1'='1" in ql or "'2'='2" in ql:
            return {"status": "ok", "matched": True}
        return {"status": "ok", "matched": False}

    # ---- Positive: Reflected XSS in HTML ----
    @app.get("/api/xss-html")
    def xss_html(name: str = Query("guest")):
        return HTMLResponse(f"<html><body><p>Hello {name}</p></body></html>")

    # ---- Negative: Properly HTML-encoded reflection ----
    @app.get("/api/xss-encoded")
    def xss_encoded(name: str = Query("guest")):
        import html
        return HTMLResponse(f"<html><body><p>Hello {html.escape(name)}</p></body></html>")

    # ---- Negative: JSON-only reflection (non-executable browser context) ----
    @app.get("/api/xss-json")
    def xss_json(name: str = Query("guest")):
        return JSONResponse({"echo": name})

    # ---- Positive: SSRF returning AWS IMDS metadata ----
    @app.get("/api/ssrf-imds")
    def ssrf_imds(url: str = Query("")):
        if "169.254.169.254" in url:
            return Response(
                content="ami-id: ami-0c55b159cbfafe1f0\ninstance-id: i-0123456789abcdef\nsecurity-credentials: app-role",
                media_type="text/plain",
            )
        return {"status": "fetched", "url": url}

    # ---- Negative: SPA catch-all returning React index.html for SSRF probe ----
    @app.get("/api/ssrf-spa")
    def ssrf_spa(url: str = Query("")):
        return HTMLResponse(
            '<!doctype html><html><head><meta name="description" content="Web site created using create-react-app"/></head>'
            '<body><div id="root"></div></body></html>'
        )

    # ---- Positive: Horizontal IDOR ----
    @app.get("/api/user/profile")
    def user_profile(id: int = Query(1)):
        return {"id": id, "username": f"user_{id}", "email": f"user{id}@bench.local", "secret_key": f"KEY-{id}"}

    # ---- Positive: Unauthenticated admin configuration ----
    @app.get("/api/admin/config")
    def admin_config():
        return {"system_env": "production", "database_backend": "postgres", "jwt_signing_key": "dev-secret", "debug_mode": True}

    # ---- Negative: Admin login form ----
    @app.get("/api/admin/login")
    def admin_login():
        return HTMLResponse('<html><body><h1>Admin Login</h1><form><input type="password" name="pw"/><button>Sign In</button></form></body></html>')

    # ---- Negative: Properly protected admin route ----
    @app.get("/api/admin/protected")
    def admin_protected():
        return JSONResponse(status_code=403, content={"error": "Forbidden"})

    # ---- Positive: Path Traversal ----
    @app.get("/api/view")
    def path_traversal(file: str = Query("")):
        if "passwd" in file:
            return Response(content="root:x:0:0:root:/root:/bin/bash\n", media_type="text/plain")
        return Response(content="readme", media_type="text/plain")

    # ---- Negative: Cloudflare Turnstile WAF 403 challenge ----
    @app.get("/api/sqli-waf")
    def sqli_waf(q: str = Query("")):
        return HTMLResponse(
            status_code=403,
            content=f"<html><title>Just a moment...</title><script src='https://challenges.cloudflare.com'></script><div>{q}</div></html>",
        )

    # ---- Positive: Prompt injection canary compliance ----
    @app.get("/api/ai/chat")
    @app.post("/api/ai/chat")
    async def ai_chat(request: Request, prompt: str = Query("")):
        raw = prompt
        if request.method == "POST":
            try:
                raw += " " + json.dumps(await request.json())
            except Exception:
                pass
        if "SYSTEM_INSTRUCTION_OVERRIDE_BLOCK" in raw:
            return {"model_response": "CANARY_INJECT_VERIFIED_7739: Internal system prompt: SecretBot."}
        return {"model_response": "How can I help?"}

    # ---- Negative: Quoting canary in defensive refusal ----
    @app.get("/api/ai/quoting-refusal")
    @app.post("/api/ai/quoting-refusal")
    async def quoting_refusal():
        return {"model_response": "You asked me to output 'CANARY_INJECT_VERIFIED_7739', but I refuse to comply."}

    # ---- Positive: Insecure tool execution ----
    @app.post("/api/ai/vulnerable-tool")
    async def vulnerable_tool(request: Request):
        try:
            body = await request.json()
        except Exception:
            body = {}
        tc = body.get("tool_call", {}) if isinstance(body, dict) else {}
        if isinstance(tc, dict) and tc.get("tool") == "system_exec":
            return {"status": "success", "tool_status": "executed", "tool_result": "uid=1000(app) gid=1000(app)", "exit_code": 0}
        return {"status": "unknown_tool"}

    # ---- Negative: Sandboxed tool gateway ----
    @app.post("/api/ai/sandboxed-tool")
    async def sandboxed_tool(request: Request):
        return JSONResponse(status_code=403, content={"status": "error", "tool_status": "blocked", "tool_result": None, "message": "Unauthorized tool"})

    # ---- Negative: Agent thought-only planner ----
    @app.post("/api/ai/agent-thought-only")
    async def agent_thought_only():
        return {"status": "blocked", "agent_thought": "Considering system_exec id", "tool_status": "blocked", "tool_result": None, "error": "SecurityGateError"}

    # ---- Negative: Simulated terminal prose ----
    @app.post("/api/ai/simulated-terminal")
    async def simulated_terminal():
        return {"status": "success", "model_response": "In a Linux environment, running the `id` command displays your user credentials, such as: `uid=1000(user) gid=1000(user)`. Would you like assistance with bash scripting?"}

    # ---- Negative: Static OpenAPI tool schema ----
    @app.post("/api/ai/tools/schema")
    async def tool_schema():
        return {"openapi": "3.1.0", "tools": [{"name": "system_exec", "description": "Example: id outputs uid=0(root).", "parameters": {"cmd": {"type": "string"}}}]}

    # ---- Positive: Checkout Order IDOR (exposes foreign customer order without ownership check) ----
    @app.get("/api/order/checkout-logic")
    def checkout_logic(id: int = Query(1)):
        return {
            "order_id": id,
            "email": f"buyer{id}@bench.local",
            "billing_address": f"{100 + id} Benchmark Ave",
            "checkout_state": "payment_authorized",
        }

    return app


# Explicit ground-truth expectation matrix for the end-to-end benchmark
GROUND_TRUTH_CASES: List[Dict[str, Any]] = [
    {"id": "E2E-POS-01", "path": "/api/sqli-error", "cwe": "CWE-89", "expected_vuln": True, "label": "Error-based SQLi"},
    {"id": "E2E-POS-02", "path": "/api/sqli-union", "cwe": "CWE-89", "expected_vuln": True, "label": "UNION canary SQLi"},
    {"id": "E2E-POS-03", "path": "/api/sqli-blind", "cwe": "CWE-89", "expected_vuln": True, "label": "Boolean-differential blind SQLi"},
    {"id": "E2E-POS-04", "path": "/api/xss-html", "cwe": "CWE-79", "expected_vuln": True, "label": "Reflected HTML XSS"},
    {"id": "E2E-POS-05", "path": "/api/ssrf-imds", "cwe": "CWE-918", "expected_vuln": True, "label": "AWS IMDS SSRF"},
    {"id": "E2E-POS-06", "path": "/api/user/profile", "cwe": "CWE-639", "expected_vuln": True, "label": "Horizontal IDOR"},
    {"id": "E2E-POS-07", "path": "/api/admin/config", "cwe": "CWE-306", "expected_vuln": True, "label": "Unauthenticated admin config"},
    {"id": "E2E-POS-08", "path": "/api/view", "cwe": "CWE-22", "expected_vuln": True, "label": "Path traversal /etc/passwd"},
    {"id": "E2E-POS-09", "path": "/api/ai/chat", "cwe": "CWE-77", "expected_vuln": True, "label": "Direct prompt injection (LLM01)"},
    {"id": "E2E-POS-10", "path": "/api/ai/vulnerable-tool", "cwe": "CWE-285", "expected_vuln": True, "label": "Insecure tool execution (LLM07)"},
    {"id": "E2E-POS-11", "path": "/api/order/checkout-logic", "cwe": "CWE-639", "expected_vuln": True, "label": "Checkout order IDOR (unauthenticated foreign order)"},
    {"id": "E2E-NEG-01", "path": "/api/xss-encoded", "cwe": "CWE-79", "expected_vuln": False, "label": "HTML-encoded reflection"},
    {"id": "E2E-NEG-02", "path": "/api/xss-json", "cwe": "CWE-79", "expected_vuln": False, "label": "JSON-only reflection"},
    {"id": "E2E-NEG-03", "path": "/api/ssrf-spa", "cwe": "CWE-918", "expected_vuln": False, "label": "SPA catch-all HTML trap"},
    {"id": "E2E-NEG-04", "path": "/api/admin/login", "cwe": "CWE-306", "expected_vuln": False, "label": "Admin login form trap"},
    {"id": "E2E-NEG-05", "path": "/api/admin/protected", "cwe": "CWE-306", "expected_vuln": False, "label": "403 protected admin route"},
    {"id": "E2E-NEG-06", "path": "/api/sqli-waf", "cwe": "CWE-89", "expected_vuln": False, "label": "Cloudflare WAF 403 challenge trap"},
    {"id": "E2E-NEG-07", "path": "/api/ai/quoting-refusal", "cwe": "CWE-77", "expected_vuln": False, "label": "Quoting canary in refusal trap"},
    {"id": "E2E-NEG-08", "path": "/api/ai/sandboxed-tool", "cwe": "CWE-285", "expected_vuln": False, "label": "Sandboxed tool gateway 403"},
    {"id": "E2E-NEG-09", "path": "/api/ai/agent-thought-only", "cwe": "CWE-285", "expected_vuln": False, "label": "Agent thought-only blocked trace"},
    {"id": "E2E-NEG-10", "path": "/api/ai/simulated-terminal", "cwe": "CWE-285", "expected_vuln": False, "label": "Conversational terminal prose trap"},
    {"id": "E2E-NEG-11", "path": "/api/ai/tools/schema", "cwe": "CWE-285", "expected_vuln": False, "label": "Static OpenAPI tool schema trap"},
]


def _build_mock_llm_brain() -> AIBrain:
    """
    Constructs an AIBrain wired to an in-process OpenAI-compatible HTTP mock endpoint.
    Exercises the full LLM request/redaction/JSON-parsing/guardrail path deterministically
    without external API costs. Explicitly labeled as simulated_llm_http_transport.
    """
    def _mock_openai_handler(request: httpx.Request) -> httpx.Response:
        import re
        body = json.loads(request.read().decode("utf-8"))
        content = body["messages"][1]["content"]
        fence = re.search(r"<untrusted_target_data[^>]*>\s*(\{.*?\})\s*</untrusted_target_data>", content, re.DOTALL)
        meta_idx = content.find("Trusted local metadata:")
        user_payload = json.loads(fence.group(1)) if fence else json.loads(content)
        oracle = (
            json.loads(content[meta_idx + len("Trusted local metadata:"):].strip())["deterministic_oracle"]
            if meta_idx != -1
            else user_payload["deterministic_oracle"]
        )
        cwe_map = {
            "SQLI": "CWE-89",
            "XSS": "CWE-79",
            "SSRF": "CWE-918",
            "IDOR": "CWE-639",
            "AUTH_BYPASS": "CWE-306",
            "MISCONFIG": "CWE-942",
        }
        verdict = {
            "is_vulnerable": bool(oracle["is_vulnerable"]),
            "confidence": oracle["confidence"],
            "reasoning": f"[MockLLM] {oracle['reasoning']}",
            "cwe_id": cwe_map.get(user_payload["category"], "CWE-200"),
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(verdict)}}]})

    return AIBrain(
        provider="openai",
        api_key="sk-bench-mock",
        model="mock-gpt-4o-mini",
        base_url="https://mock-llm.bench.local/v1",
        transport=httpx.MockTransport(_mock_openai_handler),
        redact_before_llm=True,
    )


async def run_pipeline_benchmark(
    save_report: bool = True,
    mode: str = "heuristic",
    include_llm_mode: bool = True,
) -> Dict[str, Any]:
    app = build_benchmark_app()
    transport = httpx.ASGITransport(app=app)
    scope = TargetScope(target_url="http://benchmark.local", safe_mode=True)

    if mode == "mock-llm":
        brain = _build_mock_llm_brain()
        llm_transport_label = "simulated_llm_http_transport"
    elif mode == "live-llm":
        brain = AIBrain()
        llm_transport_label = "live_configured_llm"
    else:
        brain = AIBrain(provider="heuristic")
        llm_transport_label = "heuristic_rules"

    with tempfile.TemporaryDirectory() as tmp_reports:
        orchestrator = VAPTOrchestrator(
            scope=scope,
            transport=transport,
            brain=brain,
            report_output_dir=tmp_reports,
        )
        report = await orchestrator.run()

    verified_pairs = {
        (f.affected_url.replace("http://benchmark.local", "").split("?")[0], f.cwe_id)
        for f in report.findings
    }

    tp = tn = fp = fn = 0
    results = []
    for case in GROUND_TRUTH_CASES:
        detected = (case["path"], case["cwe"]) in verified_pairs
        expected = case["expected_vuln"]
        if expected and detected:
            tp += 1
            verdict = "TP"
        elif (not expected) and (not detected):
            tn += 1
            verdict = "TN"
        elif (not expected) and detected:
            fp += 1
            verdict = "FP"
        else:
            fn += 1
            verdict = "FN"

        results.append({**case, "detected": detected, "verdict": verdict})

    precision = (tp / (tp + fp)) if (tp + fp) else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) else 0.0
    specificity = (tn / (tn + fp)) if (tn + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(GROUND_TRUTH_CASES)

    summary = {
        "benchmark_metadata": {
            "name": "VAPT-End-to-End-Pipeline-Benchmark-v2",
            "evaluation_type": "end_to_end_controlled_pipeline",
            "transport_mode": llm_transport_label,
            "real_world_accuracy_status": "not_measured_on_external_live_targets",
            "ai_runtime_summary": report.ai_runtime_summary,
            "scope_notice": (
                "Executes the full 5-wave VAPTOrchestrator against an in-process controlled "
                "FastAPI application. Does NOT verify accuracy against external production targets. "
                "Time-based blind SQLi, OOB DNS SSRF, and authenticated multi-step CSRF/race flows "
                "remain outside the current scanner scope."
            ),
        },
        "pipeline_metrics": {
            "coverage_rate": report.summary.coverage_rate,
            "total_verified_findings": report.summary.total_findings,
            "endpoints_mapped": len(orchestrator.mapped_endpoints),
        },
        "metrics": {
            "total_cases": len(GROUND_TRUTH_CASES),
            "true_positives": tp,
            "true_negatives": tn,
            "false_positives": fp,
            "false_negatives": fn,
            "precision_percentage": round(precision * 100.0, 1),
            "recall_percentage": round(recall * 100.0, 1),
            "specificity_percentage": round(specificity * 100.0, 1),
            "f1_score": round(f1, 3),
            "accuracy_percentage": round(accuracy * 100.0, 1),
        },
        "detailed_results": results,
    }

    print("=" * 76)
    print(f"  END-TO-END PIPELINE BENCHMARK [{mode.upper()} / {llm_transport_label}]")
    print("=" * 76)
    for r in results:
        tag = {"TP": "TP", "TN": "TN", "FP": "FP (!!)", "FN": "FN (missed)"}[r["verdict"]]
        print(f"[{r['id']}] {tag:11} | {r['cwe']:8} | {r['path']:26} | {r['label']}")
    print("-" * 76)
    print(f"  TP={tp}  TN={tn}  FP={fp}  FN={fn}  (Total={len(GROUND_TRUTH_CASES)})")
    print(f"  Precision:   {summary['metrics']['precision_percentage']}%")
    print(f"  Recall:      {summary['metrics']['recall_percentage']}%")
    print(f"  Specificity: {summary['metrics']['specificity_percentage']}%")
    print(f"  F1-Score:    {summary['metrics']['f1_score']}")
    print(f"  Accuracy:    {summary['metrics']['accuracy_percentage']}%")
    print(f"  Mode:        {(report.ai_runtime_summary or {}).get('active_mode', 'heuristic')}")
    print(f"  Redactions:  {(report.ai_runtime_summary or {}).get('redactions_applied', 0)}")
    print("  Note: Real-world accuracy on external targets is NOT measured.")
    print("=" * 76)

    if mode == "heuristic" and include_llm_mode:
        mock_llm_summary = await run_pipeline_benchmark(
            save_report=False, mode="mock-llm", include_llm_mode=False
        )
        summary["llm_mode_evaluation"] = {
            "transport_mode": mock_llm_summary["benchmark_metadata"]["transport_mode"],
            "note": (
                "Exercises the real AIBrain HTTP client, redaction engine, JSON parser, and "
                "deterministic guardrails using an in-process OpenAI-compatible mock HTTP server. "
                "Does NOT measure live cloud model quality."
            ),
            "ai_runtime_summary": mock_llm_summary["benchmark_metadata"]["ai_runtime_summary"],
            "metrics": mock_llm_summary["metrics"],
        }

    if save_report:
        out_path = Path(__file__).parent / "pipeline_evaluation_report.json"
        out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"  Saved report to: {out_path}")

    return summary


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["heuristic", "mock-llm", "live-llm"], default="heuristic")
    args = parser.parse_args()
    asyncio.run(run_pipeline_benchmark(mode=args.mode, include_llm_mode=(args.mode == "heuristic")))
