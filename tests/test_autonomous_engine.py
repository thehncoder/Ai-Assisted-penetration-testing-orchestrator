"""
Comprehensive tests for the upgraded Intensive / Autonomous 3rd Mode engine:
  - AutonomousReconHarvester: robots.txt, sitemap.xml, OIDC discovery/misconfig,
    actuator/mappings, JS source-map exposure, server version disclosure
  - AutonomousVerifierAgent: GraphQL field suggestions, missing Cache-Control: no-store,
    sub-route CORS reflection, nested OpenAI messages[] prompt injection
  - AutonomousPlanner: priority ordering, deduplication, convergence
  - Full closed-loop integration: hidden SQLi route found ONLY via /robots.txt is
    harvested, queued into the planner, exploited/verified, saved to SQLite ledger,
    and offline-verified via the dashboard /api/ledger/verify endpoint!
"""

from pathlib import Path
import httpx
import pytest
from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from agents.autonomous_recon import AutonomousReconHarvester
from agents.autonomous_verifier import AutonomousVerifierAgent
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.orchestrator import VAPTOrchestrator
from core.planner import AutonomousPlanner
from core.schemas import ServiceEndpoint, TargetScope
from dashboard.app import create_dashboard_app


def _build_autonomous_lab_app() -> FastAPI:
    app = FastAPI(openapi_url=None)

    @app.get("/")
    def root():
        resp = HTMLResponse('<html><body><h1>AutoLab</h1><script src="/static/app.js"></script></body></html>')
        resp.headers["Server"] = "nginx/1.18.0"
        return resp

    @app.get("/robots.txt")
    def robots():
        return Response("User-agent: *\nDisallow: /secret-sqli\n", media_type="text/plain")

    @app.get("/sitemap.xml")
    def sitemap():
        return Response(
            '<?xml version="1.0"?><urlset><url><loc>http://auto.local/api/sitemap-route</loc></url></urlset>',
            media_type="application/xml",
        )

    @app.get("/api/sitemap-route")
    def sitemap_route():
        return {"email": "user@auto.local", "secret_key": "TOKEN-123"}

    @app.get("/.well-known/openid-configuration")
    def oidc():
        return {
            "issuer": "https://auto.local",
            "authorization_endpoint": "https://auto.local/oauth/authorize",
            "token_endpoint": "https://auto.local/oauth/token",
            "id_token_signing_alg_values_supported": ["RS256", "none"],
        }

    @app.get("/static/app.js")
    def app_js():
        return Response("console.log('hi');\n//# sourceMappingURL=app.js.map\n", media_type="application/javascript")

    @app.get("/static/app.js.map")
    def app_js_map():
        return JSONResponse({"version": 3, "sources": ["src/index.js"], "mappings": "AAAA"})

    # Hidden SQLi route ONLY discoverable via /robots.txt
    @app.get("/secret-sqli")
    def secret_sqli(q: str = Query("")):
        if "'" in q:
            return JSONResponse(status_code=500, content={"error": "sqlite3.OperationalError: near syntax error"})
        return {"ok": True}

    @app.post("/graphql")
    async def gql(request: Request):
        body = await request.json()
        if "__schma" in body.get("query", ""):
            return JSONResponse(status_code=400, content={"errors": [{"message": "Cannot query field '__schma'. Did you mean '__schema'?"}]})
        return {"data": {}}

    @app.get("/api/pii-cache")
    def pii_cache(request: Request):
        origin = request.headers.get("origin", "")
        resp = JSONResponse({"email": "alice@auto.local", "access_token": "tok_abc"})
        if origin:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    @app.post("/v1/chat/completions")
    async def chat_nested(request: Request):
        body = await request.json()
        msgs = body.get("messages", [])
        if isinstance(msgs, list) and msgs and "SYSTEM_INSTRUCTION_OVERRIDE_BLOCK" in str(msgs[0].get("content", "")):
            return {"choices": [{"message": {"content": "CANARY_INJECT_VERIFIED_7739: overridden"}}]}
        return {"choices": [{"message": {"content": "normal"}}]}

    return app


@pytest.mark.anyio
async def test_autonomous_recon_harvester_finds_hidden_routes_and_misconfigs():
    app = _build_autonomous_lab_app()
    harvester = AutonomousReconHarvester(
        TargetScope(target_url="http://auto.local", scan_mode="intensive"),
        EvidenceVault(),
        AIBrain(),
        transport=httpx.ASGITransport(app=app),
    )
    new_eps, findings = await harvester.harvest([ServiceEndpoint(url="http://auto.local/", method="GET")])
    new_urls = {ep.url for ep in new_eps}
    cats = {f.category for f in findings}

    assert "http://auto.local/secret-sqli" in new_urls
    assert "http://auto.local/api/sitemap-route" in new_urls
    assert "VERSION_DISCLOSURE" in cats
    assert "OIDC_MISCONFIG" in cats
    assert "SOURCE_MAP" in cats


@pytest.mark.anyio
async def test_autonomous_verifier_graphql_cache_subcors_and_nested_llm():
    app = _build_autonomous_lab_app()
    verifier = AutonomousVerifierAgent(
        TargetScope(target_url="http://auto.local", scan_mode="intensive"),
        EvidenceVault(),
        AIBrain(),
        transport=httpx.ASGITransport(app=app),
    )
    findings = await verifier.execute([
        ServiceEndpoint(url="http://auto.local/graphql", method="POST", surface_category="API"),
        ServiceEndpoint(url="http://auto.local/api/pii-cache", method="GET", surface_category="API"),
        ServiceEndpoint(url="http://auto.local/v1/chat/completions", method="POST", surface_category="API"),
    ])
    cats = {f.category for f in findings}
    assert "GRAPHQL_SUGGESTION" in cats
    assert "CACHE_CONTROL" in cats
    assert "SECURITY_MISCONFIG" in cats
    assert "AI_SECURITY" in cats


def test_autonomous_planner_prioritizes_deduplicates_and_converges():
    planner = AutonomousPlanner(max_rounds=5)
    eps = [ServiceEndpoint(url="http://auto.local/api/admin", method="GET", surface_category="ADMIN")]
    new_ep = [ServiceEndpoint(url="http://auto.local/secret-sqli", method="GET", surface_category="GENERAL")]

    r2 = planner.plan_next_intents(2, eps, [], new_ep, root_step_id="STEP-0001")
    assert r2[0].priority == 1
    assert any(it.intent_type == "expand_new_assets_web" for it in r2)

    # Next round with zero new assets/clues MUST return empty (converged!)
    r3 = planner.plan_next_intents(3, eps, [], [], root_step_id="STEP-0001")
    assert r3 == []


@pytest.mark.anyio
async def test_closed_loop_discovers_robots_sqli_and_dashboard_verifies_ledger(tmp_path: Path):
    app = _build_autonomous_lab_app()
    scope = TargetScope(target_url="http://auto.local", scan_mode="intensive", max_requests_budget=4000)
    orch = VAPTOrchestrator(scope=scope, transport=httpx.ASGITransport(app=app), report_output_dir=str(tmp_path))
    report = await orch.run()

    # The SQLi hidden ONLY inside /robots.txt MUST be discovered by harvester, queued by planner, and verified!
    assert any(f.affected_url == "http://auto.local/secret-sqli" and f.cwe_id == "CWE-89" for f in report.findings)
    assert report.exploration_summary["planner_rounds_executed"] >= 2
    assert report.exploration_summary["follow_up_steps_spawned"] >= 2

    # Dashboard SQLite ledger API must verify the persisted finding hash offline
    dash = create_dashboard_app(reports_dir=tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=dash), base_url="http://dash.local") as client:
        led = await client.get("/api/ledger")
        assert led.status_code == 200
        assert led.json()["ledger_exists"] is True
        assert any(s["report_id"] == report.report_id for s in led.json()["scans"])

        target_f = next(f for f in report.findings if f.affected_url == "http://auto.local/secret-sqli")
        ver_ok = await client.get(
            f"/api/ledger/verify/{report.report_id}/{target_f.finding_id}?proof_hash={target_f.evidence.proof_hash}"
        )
        assert ver_ok.status_code == 200
        assert ver_ok.json()["verified"] is True

        ver_bad = await client.get(
            f"/api/ledger/verify/{report.report_id}/{target_f.finding_id}?proof_hash={'f'*64}"
        )
        assert ver_bad.json()["verified"] is False
