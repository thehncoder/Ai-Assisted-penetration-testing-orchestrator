"""
Integration & security tests for the FastAPI Web Dashboard.
"""

import asyncio
from pathlib import Path
import httpx
import pytest

from dashboard.app import create_dashboard_app


@pytest.mark.anyio
async def test_dashboard_security_headers_and_path_traversal_protection(tmp_path: Path):
    app = create_dashboard_app(reports_dir=tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://dash.local") as client:
        home = await client.get("/")
        assert home.status_code == 200
        assert home.headers.get("x-frame-options") == "DENY"
        assert home.headers.get("x-content-type-options") == "nosniff"
        assert "default-src 'self'" in home.headers.get("content-security-policy", "")
        assert "AI" in home.text and "VAPT" in home.text

        health = await client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["llm"]["redact_before_llm"] is True

        # Path traversal attempts must be rejected
        bad1 = await client.get("/api/reports/..%2F..%2Fcore%2Fschemas.py")
        assert bad1.status_code in (400, 404)
        bad2 = await client.get("/api/reports/evil.txt")
        assert bad2.status_code == 400


@pytest.mark.anyio
async def test_dashboard_runs_real_mock_scan_and_serves_full_body_hash(tmp_path: Path):
    app = create_dashboard_app(reports_dir=tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://dash.local") as client:
        start = await client.post("/api/scan", json={"use_mock_target": True, "safe_mode": True})
        assert start.status_code == 200
        job_id = start.json()["job_id"]

        final_job = None
        for _ in range(60):
            jr = await client.get(f"/api/scans/{job_id}")
            assert jr.status_code == 200
            final_job = jr.json()
            if final_job["status"] != "running":
                break
            await asyncio.sleep(0.1)

        assert final_job is not None
        assert final_job["status"] == "completed", final_job.get("error")
        report_filename = final_job["report_filename"]

        reports_list = await client.get("/api/reports")
        assert reports_list.status_code == 200
        assert any(r["filename"] == report_filename for r in reports_list.json()["reports"])

        rep = await client.get(f"/api/reports/{report_filename}")
        assert rep.status_code == 200
        findings = rep.json()["findings"]
        assert len(findings) > 0
        # Full 64-char SHA-256 of the ENTIRE response body must be present
        assert len(findings[0]["evidence"]["response_body_sha256"]) == 64
        assert len(findings[0]["evidence"]["proof_hash"]) == 64
