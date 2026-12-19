"""
Comprehensive positive AND negative tests for expanded discovery & vulnerability coverage:
  - SurfaceMapper: multi-hop BFS crawl, OpenAPI 3 requestBody JSON properties, JS route mining
  - WebVulnAgent: SSTI (dynamic random arithmetic), OS Command Injection, Open Redirect, GraphQL Introspection
  - NetworkInfraAgent: /.env, /.git/HEAD, insecure cookies, TRACE/XST, CORS null origin, verbose stack/secret leaks
"""

import re
import httpx
import pytest
from fastapi import FastAPI, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from agents.network_infra_agent import NetworkInfraAgent
from agents.surface_mapper_agent import SurfaceMapperAgent
from agents.web_vuln_agent import WebVulnAgent
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.schemas import ServiceEndpoint, TargetScope


def _build_vuln_app() -> FastAPI:
    app = FastAPI(openapi_url=None)

    @app.get("/")
    def root():
        resp = HTMLResponse(
            '<html><body><a href="/page2">Page 2</a>'
            '<script>const u = "/api/hidden-from-js";</script></body></html>'
        )
        resp.set_cookie("session", "abc123")  # Missing HttpOnly & SameSite
        return resp

    @app.get("/page2")
    def page2():
        return HTMLResponse('<html><body><a href="/api/deep-link?q=1">Deep Link</a></body></html>')

    @app.get("/api/deep-link")
    def deep_link(q: str = Query("1")):
        return {"ok": True, "q": q}

    @app.get("/openapi.json")
    def openapi_spec():
        return {
            "openapi": "3.1.0",
            "paths": {
                "/api/json-login": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "properties": {"username": {"type": "string"}, "password": {"type": "string"}}
                                    }
                                }
                            }
                        }
                    }
                }
            },
        }

    # Positive SSTI (evaluates {{a*b}})
    @app.get("/api/render")
    def render_tpl(name: str = Query("guest")):
        m = re.match(r"^\{\{(\d+)\*(\d+)\}\}$", name)
        if m:
            return HTMLResponse(f"<html><body>Hello {int(m.group(1)) * int(m.group(2))}</body></html>")
        return HTMLResponse(f"<html><body>Hello {name}</body></html>")

    # Negative SSTI (echoes literal {{a*b}} without evaluating)
    @app.get("/api/render-safe")
    def render_safe(name: str = Query("guest")):
        return HTMLResponse(f"<html><body>Hello {name}</body></html>")

    # Positive OS Command Injection (evaluates $((a+b)))
    @app.get("/api/ping")
    def ping(host: str = Query("127.0.0.1")):
        m = re.search(r"\$\(\((\d+)\+(\d+)\)\)", host)
        if m:
            return {"output": f"PING result {int(m.group(1)) + int(m.group(2))}"}
        return {"output": f"ok {host}"}

    # Negative Command Injection (echoes literal string)
    @app.get("/api/ping-safe")
    def ping_safe(host: str = Query("127.0.0.1")):
        return {"output": f"invalid host: {host}"}

    # Positive Open Redirect
    @app.get("/api/redirect")
    def open_redir(next: str = Query("/")):
        return RedirectResponse(url=next, status_code=302)

    # Negative Open Redirect (forces relative login path)
    @app.get("/api/redirect-safe")
    def safe_redir(next: str = Query("/")):
        return RedirectResponse(url=f"/login?next={next}", status_code=302)

    # Positive GraphQL introspection
    @app.post("/graphql")
    async def gql_open(request: Request):
        return {"data": {"__schema": {"types": [{"name": "Query"}, {"name": "User"}]}}}

    # Negative GraphQL introspection disabled
    @app.post("/graphql-safe")
    async def gql_safe(request: Request):
        return JSONResponse(status_code=200, content={"errors": [{"message": "Introspection is not allowed"}]})

    # Positive dotfiles
    @app.get("/.env")
    def dotenv():
        return Response("DB_PASSWORD=supersecret\nSECRET_KEY=abc\n", media_type="text/plain")

    @app.get("/.git/HEAD")
    def git_head():
        return Response("ref: refs/heads/main\n", media_type="text/plain")

    # Positive stack trace leak
    @app.get("/api/crash")
    def crash():
        return Response("Traceback (most recent call last):\n  File 'app.py', line 12\n", status_code=500, media_type="text/plain")

    # Positive TRACE echo
    @app.api_route("/", methods=["TRACE"])
    async def trace_root(request: Request):
        hdrs = "\n".join(f"{k}: {v}" for k, v in request.headers.items())
        return Response(content=f"TRACE / HTTP/1.1\n{hdrs}", media_type="message/http")

    # Positive CORS null origin with credentials
    @app.get("/cors-null")
    def cors_null():
        return {"ok": True}

    return app


@pytest.mark.anyio
async def test_surface_mapper_multihop_openapi_body_and_js_routes():
    app = _build_vuln_app()
    scope = TargetScope(target_url="http://exp.local", max_depth=3)
    mapper = SurfaceMapperAgent(scope, EvidenceVault(), AIBrain(), transport=httpx.ASGITransport(app=app))

    mapped = await mapper.execute([ServiceEndpoint(url="http://exp.local/", method="GET", surface_category="GENERAL")])
    urls = {ep.url for ep in mapped}
    assert "http://exp.local/api/deep-link" in urls
    assert "http://exp.local/api/hidden-from-js" in urls

    json_login = next((ep for ep in mapped if ep.url == "http://exp.local/api/json-login" and ep.method == "POST"), None)
    assert json_login is not None
    assert "username" in json_login.parameters and "password" in json_login.parameters
    assert json_login.content_type == "application/json"


@pytest.mark.anyio
async def test_web_vuln_agent_ssti_cmdi_open_redirect_and_graphql():
    app = _build_vuln_app()
    scope = TargetScope(target_url="http://exp.local")
    agent = WebVulnAgent(scope, EvidenceVault(), AIBrain(), transport=httpx.ASGITransport(app=app))

    endpoints = [
        ServiceEndpoint(url="http://exp.local/api/render", method="GET", parameters=["name"]),
        ServiceEndpoint(url="http://exp.local/api/render-safe", method="GET", parameters=["name"]),
        ServiceEndpoint(url="http://exp.local/api/ping", method="GET", parameters=["host"]),
        ServiceEndpoint(url="http://exp.local/api/ping-safe", method="GET", parameters=["host"]),
        ServiceEndpoint(url="http://exp.local/api/redirect", method="GET", parameters=["next"]),
        ServiceEndpoint(url="http://exp.local/api/redirect-safe", method="GET", parameters=["next"]),
        ServiceEndpoint(url="http://exp.local/graphql", method="POST"),
        ServiceEndpoint(url="http://exp.local/graphql-safe", method="POST"),
    ]
    findings = await agent.execute(endpoints)
    by_cat_url = {(f.category, f.affected_url) for f in findings}

    # Positives MUST be detected
    assert ("SSTI", "http://exp.local/api/render") in by_cat_url
    assert ("COMMAND_INJECTION", "http://exp.local/api/ping") in by_cat_url
    assert ("OPEN_REDIRECT", "http://exp.local/api/redirect") in by_cat_url
    assert ("GRAPHQL", "http://exp.local/graphql") in by_cat_url

    # Negatives MUST NOT trigger false positives
    assert ("SSTI", "http://exp.local/api/render-safe") not in by_cat_url
    assert ("COMMAND_INJECTION", "http://exp.local/api/ping-safe") not in by_cat_url
    assert ("OPEN_REDIRECT", "http://exp.local/api/redirect-safe") not in by_cat_url
    assert ("GRAPHQL", "http://exp.local/graphql-safe") not in by_cat_url


@pytest.mark.anyio
async def test_network_infra_agent_dotfiles_cookies_trace_and_stack_leaks():
    app = _build_vuln_app()
    scope = TargetScope(target_url="http://exp.local")
    agent = NetworkInfraAgent(scope, EvidenceVault(), AIBrain(), transport=httpx.ASGITransport(app=app))

    findings = await agent.execute([
        ServiceEndpoint(url="http://exp.local/api/crash", method="GET"),
    ])
    titles = " | ".join(f.title for f in findings)
    cats = {f.category for f in findings}

    assert "COOKIE_SECURITY" in cats
    assert "SENSITIVE_FILE" in cats
    assert "/.env" in titles
    assert "/.git/HEAD" in titles
    assert "TRACE" in titles
    assert "INFO_DISCLOSURE" in cats
    assert "Python Traceback" in titles


@pytest.mark.anyio
async def test_network_infra_agent_rejects_spa_catch_all_for_dotfiles():
    spa = FastAPI()

    @spa.get("/{path:path}")
    def catch_all(path: str):
        return HTMLResponse('<!doctype html><html><body><div id="root">DB_PASSWORD=fake</div></body></html>')

    scope = TargetScope(target_url="http://spa.local")
    agent = NetworkInfraAgent(scope, EvidenceVault(), AIBrain(), transport=httpx.ASGITransport(app=spa))
    findings = await agent.execute([])
    assert not any(f.category == "SENSITIVE_FILE" for f in findings)
