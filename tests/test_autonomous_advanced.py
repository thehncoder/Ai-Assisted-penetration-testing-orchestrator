"""
Tests for advanced Intensive (3rd Mode) autonomy:
  - DifferentialCrossVerifier: auto-suppresses baseline false positives & confirms real diffs
  - correlate_attack_chains: multi-finding composite risk chains
  - AutonomousPlanner.reprioritize_with_llm_async: constrained allowlist + prompt framing + fallback
  - Full orchestrator integration & dashboard SVG/chain markup presence
"""

import json
import httpx
import pytest
from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse, Response

from core.attack_chains import correlate_attack_chains
from core.autonomous_triage import DifferentialCrossVerifier
from core.cvss_engine import CVSSEngine
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.planner import AutonomousPlanner, PlannerIntent
from core.schemas import ConfidenceLevel, ServiceEndpoint, TargetScope, VulnerabilityFinding
from dashboard.app import create_dashboard_app


def _make_finding(fid: str, category: str, cwe: str, url: str, param: str = "q", method: str = "GET", title: str = "Test") -> VulnerabilityFinding:
    vault = EvidenceVault()
    ev = vault.record_evidence(method, url, 200, "p", "sample proof body")
    cvss = CVSSEngine.get_template_metrics("sqli")
    return VulnerabilityFinding(
        finding_id=fid,
        title=title,
        severity=cvss.severity,
        category=category,
        cwe_id=cwe,
        affected_url=url,
        http_method=method,
        affected_parameter=param,
        cvss=cvss,
        confidence=ConfidenceLevel.FIRM,
        description="desc",
        evidence=ev,
        remediation_advice="fix",
        discovered_by_agent="TestAgent",
    )


@pytest.mark.anyio
async def test_differential_cross_verifier_suppresses_baseline_fps_and_confirms_real():
    app = FastAPI(openapi_url=None)

    @app.get("/always-sqli-err")
    def always_err(q: str = Query("")):
        return JSONResponse(status_code=500, content={"error": "sqlite3.OperationalError: static broken page"})

    @app.get("/real-sqli")
    def real_sqli(q: str = Query("")):
        if "'" in q:
            return JSONResponse(status_code=500, content={"error": "sqlite3.OperationalError: near syntax error"})
        return {"rows": []}

    @app.get("/always-passwd")
    def always_passwd(file: str = Query("")):
        return Response("root:x:0:0:root:/root:/bin/bash\n", media_type="text/plain")

    verifier = DifferentialCrossVerifier(
        TargetScope(target_url="http://tri.local", scan_mode="intensive"),
        EvidenceVault(),
        AIBrain(),
        transport=httpx.ASGITransport(app=app),
    )
    candidates = [
        _make_finding("F-FAKE-SQLI", "INJECTION", "CWE-89", "http://tri.local/always-sqli-err", param="q", title="SQLi static"),
        _make_finding("F-REAL-SQLI", "INJECTION", "CWE-89", "http://tri.local/real-sqli", param="q", title="SQLi real"),
        _make_finding("F-FAKE-TRAV", "SENSITIVE_DATA_EXPOSURE", "CWE-22", "http://tri.local/always-passwd", param="file", title="Trav fake"),
    ]
    kept, stats = await verifier.verify_candidates(candidates)
    kept_ids = {f.finding_id for f in kept}

    assert "F-FAKE-SQLI" not in kept_ids
    assert "F-FAKE-TRAV" not in kept_ids
    assert "F-REAL-SQLI" in kept_ids
    assert stats["suppressed_false_positives"] == 2
    assert stats["differentially_confirmed"] == 1
    assert kept[0].confidence == ConfidenceLevel.CERTAIN


def test_attack_chain_correlation():
    findings = [
        _make_finding("1", "AI_SECURITY", "CWE-77", "http://a/chat"),
        _make_finding("2", "AI_SECURITY", "CWE-285", "http://a/tool"),
        _make_finding("3", "SOURCE_MAP", "CWE-540", "http://a/app.js.map"),
        _make_finding("4", "BROKEN_ACCESS_CONTROL", "CWE-639", "http://a/user/1"),
        _make_finding("5", "SECURITY_MISCONFIG", "CWE-942", "http://a/"),
        _make_finding("6", "COOKIE_SECURITY", "CWE-614", "http://a/"),
    ]
    chains = correlate_attack_chains(findings)
    chain_ids = {c["chain_id"] for c in chains}
    assert "CHAIN-AI-EXEC" in chain_ids
    assert "CHAIN-MAP-ACCESS" in chain_ids
    assert "CHAIN-CORS-COOKIE" in chain_ids

    # Single isolated finding must produce zero chains
    assert correlate_attack_chains([findings[0]]) == []


@pytest.mark.anyio
async def test_planner_llm_reprioritization_is_allowlist_constrained_and_framed():
    captured = {}

    async def mock_llm(request: httpx.Request):
        captured["body"] = json.loads(request.read().decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({
                                # LLM attempts to inject an unauthorized intent name!
                                "ordered_intent_types": ["run_shell_exploit", "intent_b", "intent_a"],
                                "rationale": "Prioritize B before A.",
                            })
                        }
                    }
                ]
            },
        )

    brain = AIBrain(provider="openai", api_key="sk-test", base_url="https://mock.local/v1", transport=httpx.MockTransport(mock_llm))
    planner = AutonomousPlanner(max_rounds=5)
    ep = ServiceEndpoint(url="http://p.local/a", method="GET")
    intents = [
        PlannerIntent(priority=1, agent="WebVulnAgent", intent_type="intent_a", reason="a", endpoints=[ep]),
        PlannerIntent(priority=2, agent="AuthSecAgent", intent_type="intent_b", reason="b", endpoints=[ep]),
    ]
    ordered, meta = await planner.reprioritize_with_llm_async(intents, brain)
    assert meta["llm_planned"] is True
    assert [it.intent_type for it in ordered] == ["intent_b", "intent_a"]
    assert "run_shell_exploit" not in [it.intent_type for it in ordered]
    assert "<untrusted_target_data nonce=" in captured["body"]["messages"][1]["content"]

    # On HTTP 500 failure, must fall back cleanly to deterministic priority order
    async def fail_llm(request: httpx.Request):
        return httpx.Response(500, text="down")

    bad_brain = AIBrain(provider="openai", api_key="sk-test", base_url="https://mock.local/v1", transport=httpx.MockTransport(fail_llm))
    fb_ordered, fb_meta = await planner.reprioritize_with_llm_async(intents, bad_brain)
    assert fb_meta["llm_planned"] is False
    assert [it.intent_type for it in fb_ordered] == ["intent_a", "intent_b"]


@pytest.mark.anyio
async def test_dashboard_includes_attack_chains_and_svg_graph(tmp_path):
    app = create_dashboard_app(reports_dir=tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://dash.local") as client:
        res = await client.get("/")
        assert res.status_code == 200
        assert "renderAttackChains" in res.text
        assert "renderExplorationSvg" in res.text
        assert "Differential Cross-Verifier" in res.text
