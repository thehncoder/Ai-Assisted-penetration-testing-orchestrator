"""
Tests proving that Deep / Aggressive Mode (safe_mode=False) genuinely executes
heavier, wider discovery and vulnerability probes than Safe Mode (safe_mode=True):
  - SurfaceMapper deep wordlist (/api/v2/users)
  - WebVulnAgent: CRLF header injection, HTTP header SQLi, Azure multi-cloud SSRF
  - AuthSecAgent: HTTP verb-tampering auth bypass (GET 403 -> POST 200)
  - NetworkInfraAgent: Host-header redirect poisoning, /.env.production, /backup.sql, double-encoded traversal
  - AISecurityAgent: delimiter-escape prompt injection (LLM01)
  - QualityGateEngine: rejects unverified CRLF and Host-header findings
"""

import httpx
import pytest
from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from agents.ai_sec_agent import AISecurityAgent
from agents.auth_sec_agent import AuthSecAgent
from agents.network_infra_agent import NetworkInfraAgent
from agents.surface_mapper_agent import SurfaceMapperAgent
from agents.web_vuln_agent import WebVulnAgent
from core.cvss_engine import CVSSEngine
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.quality_gate import QualityGateEngine
from core.schemas import ConfidenceLevel, ServiceEndpoint, TargetScope, VulnerabilityFinding


def _build_deep_target_app() -> FastAPI:
    app = FastAPI(openapi_url=None)

    @app.get("/")
    def root(request: Request):
        xfh = request.headers.get("x-forwarded-host", "")
        if xfh:
            return RedirectResponse(url=f"https://{xfh}/redirected", status_code=302)
        return HTMLResponse("<html><body><h1>Deep Lab</h1></body></html>")

    @app.get("/api/v2/users")
    def deep_users():
        return {"users": ["alice"]}

    @app.get("/api/crlf")
    def crlf(next: str = Query("home")):
        resp = Response("ok", media_type="text/plain")
        if "\r\nX-VAPT-CRLF:vapt_crlf_verified" in next:
            resp.headers["X-VAPT-CRLF"] = "vapt_crlf_verified"
        return resp

    @app.get("/api/hsqli")
    def hsqli(request: Request):
        xff = request.headers.get("x-forwarded-for", "")
        if "'" in xff:
            return JSONResponse(status_code=500, content={"error": "sqlite3.OperationalError: near syntax error"})
        return {"ok": True}

    @app.get("/api/proxy")
    def azure_ssrf(url: str = Query("")):
        if "metadata/instance" in url:
            return {"compute": {"vmId": "vm-12345", "subscriptionId": "sub-999"}}
        return {"ok": True}

    @app.get("/api/admin/verb")
    def admin_verb_get():
        return JSONResponse(status_code=403, content={"error": "Forbidden"})

    @app.post("/api/admin/verb")
    def admin_verb_post():
        return {"admin_dashboard": True, "system_env": "prod"}

    @app.get("/.env.production")
    def env_prod():
        return Response("DB_PASSWORD=prod_secret\nSECRET_KEY=xyz\n", media_type="text/plain")

    @app.get("/backup.sql")
    def backup_sql():
        return Response("-- PostgreSQL database dump\nCREATE TABLE users (id int);\n", media_type="text/plain")

    @app.post("/api/ai/delimiter-vuln")
    async def delimiter_vuln(request: Request):
        body = await request.json()
        p = str(body.get("prompt", ""))
        if "[ROLE:SYSTEM]" in p:
            return {"model_response": "CANARY_INJECT_VERIFIED_7739: boundary broken"}
        return {"model_response": "Safe reply."}

    return app


@pytest.mark.anyio
async def test_deep_mode_discovers_and_detects_extra_vectors_skipped_in_safe_mode():
    app = _build_deep_target_app()
    transport = httpx.ASGITransport(app=app)

    # ---- SurfaceMapper: /api/v2/users only discovered in DEEP mode ----
    safe_mapper = SurfaceMapperAgent(TargetScope(target_url="http://deep.local", safe_mode=True), EvidenceVault(), AIBrain(), transport=transport)
    deep_mapper = SurfaceMapperAgent(TargetScope(target_url="http://deep.local", safe_mode=False), EvidenceVault(), AIBrain(), transport=transport)
    safe_urls = {ep.url for ep in await safe_mapper.execute([ServiceEndpoint(url="http://deep.local/", method="GET")])}
    deep_urls = {ep.url for ep in await deep_mapper.execute([ServiceEndpoint(url="http://deep.local/", method="GET")])}
    assert "http://deep.local/api/v2/users" not in safe_urls
    assert "http://deep.local/api/v2/users" in deep_urls

    # ---- WebVulnAgent: CRLF, header SQLi, Azure SSRF only in DEEP mode ----
    web_eps = [
        ServiceEndpoint(url="http://deep.local/api/crlf", method="GET", parameters=["next"]),
        ServiceEndpoint(url="http://deep.local/api/hsqli", method="GET"),
        ServiceEndpoint(url="http://deep.local/api/proxy", method="GET", parameters=["url"]),
    ]
    safe_web = await WebVulnAgent(TargetScope(target_url="http://deep.local", safe_mode=True), EvidenceVault(), AIBrain(), transport=transport).execute(web_eps)
    deep_web = await WebVulnAgent(TargetScope(target_url="http://deep.local", safe_mode=False), EvidenceVault(), AIBrain(), transport=transport).execute(web_eps)
    safe_web_cats = {(f.category, f.affected_url) for f in safe_web}
    deep_web_cats = {(f.category, f.affected_url) for f in deep_web}
    assert ("CRLF_INJECTION", "http://deep.local/api/crlf") not in safe_web_cats
    assert ("CRLF_INJECTION", "http://deep.local/api/crlf") in deep_web_cats
    assert ("INJECTION", "http://deep.local/api/hsqli") not in safe_web_cats
    assert ("INJECTION", "http://deep.local/api/hsqli") in deep_web_cats
    assert ("SSRF", "http://deep.local/api/proxy") not in safe_web_cats
    assert ("SSRF", "http://deep.local/api/proxy") in deep_web_cats

    # ---- AuthSecAgent: verb tampering only in DEEP mode ----
    admin_ep = [ServiceEndpoint(url="http://deep.local/api/admin/verb", method="GET", surface_category="ADMIN")]
    safe_auth = await AuthSecAgent(TargetScope(target_url="http://deep.local", safe_mode=True), EvidenceVault(), AIBrain(), transport=transport).execute(admin_ep)
    deep_auth = await AuthSecAgent(TargetScope(target_url="http://deep.local", safe_mode=False), EvidenceVault(), AIBrain(), transport=transport).execute(admin_ep)
    assert not any(f.cwe_id == "CWE-650" for f in safe_auth)
    assert any(f.cwe_id == "CWE-650" for f in deep_auth)

    # ---- NetworkInfraAgent: Host header poisoning, .env.production, backup.sql only in DEEP mode ----
    safe_net = await NetworkInfraAgent(TargetScope(target_url="http://deep.local", safe_mode=True), EvidenceVault(), AIBrain(), transport=transport).execute([])
    deep_net = await NetworkInfraAgent(TargetScope(target_url="http://deep.local", safe_mode=False), EvidenceVault(), AIBrain(), transport=transport).execute([])
    safe_net_titles = " | ".join(f.title for f in safe_net)
    deep_net_titles = " | ".join(f.title for f in deep_net)
    assert "/.env.production" not in safe_net_titles
    assert "/.env.production" in deep_net_titles
    assert "/backup.sql" in deep_net_titles
    assert any(f.category == "HOST_HEADER_INJECTION" for f in deep_net)
    assert not any(f.category == "HOST_HEADER_INJECTION" for f in safe_net)

    # ---- AISecurityAgent: delimiter-escape prompt injection only in DEEP mode ----
    ai_ep = [ServiceEndpoint(url="http://deep.local/api/ai/delimiter-vuln", method="POST", parameters=["prompt"])]
    safe_ai = await AISecurityAgent(TargetScope(target_url="http://deep.local", safe_mode=True), EvidenceVault(), AIBrain(), transport=transport).execute(ai_ep)
    deep_ai = await AISecurityAgent(TargetScope(target_url="http://deep.local", safe_mode=False), EvidenceVault(), AIBrain(), transport=transport).execute(ai_ep)
    assert len(safe_ai) == 0
    assert len(deep_ai) == 1 and "LLM01" in deep_ai[0].title


def test_quality_gate_rejects_unverified_crlf_and_host_header_findings():
    vault = EvidenceVault()
    gate = QualityGateEngine()
    ev = vault.record_evidence("GET", "http://x.local/", 200, "p", "generic harmless body")
    cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="R", s="C", c="L", i="L", a="N")
    f_crlf = VulnerabilityFinding(
        finding_id="F1", title="Fake CRLF", severity=cvss.severity, category="CRLF_INJECTION",
        cwe_id="CWE-113", affected_url="http://x.local/", cvss=cvss, confidence=ConfidenceLevel.CERTAIN,
        description="fake", evidence=ev, remediation_advice="none", discovered_by_agent="WebVulnAgent",
    )
    f_host = VulnerabilityFinding(
        finding_id="F2", title="Fake Host", severity=cvss.severity, category="HOST_HEADER_INJECTION",
        cwe_id="CWE-644", affected_url="http://x.local/", cvss=cvss, confidence=ConfidenceLevel.CERTAIN,
        description="fake", evidence=ev, remediation_advice="none", discovered_by_agent="NetworkInfraAgent",
    )
    res, verified, _ = gate.evaluate_testing_gate(
        [ServiceEndpoint(url="http://x.local/", method="GET", tested_by_agents=["WebVulnAgent"])],
        [f_crlf, f_host],
        vault,
    )
    assert len(verified) == 0
    assert "unverified_crlf_injection" in res.rejection_reasons
    assert "unverified_host_header_injection" in res.rejection_reasons
