"""
Wave 2: Attack Surface & Route Mapping Specialist Agent.
Performs multi-hop HTML/DOM crawling (up to scope.max_depth), parses HTML forms,
extracts OpenAPI/Swagger paths including OpenAPI 3 JSON requestBody properties,
mines API paths from linked/inline JavaScript, and probes common routes with
soft-404 / SPA catch-all calibration.
"""

import asyncio
import hashlib
import re
from collections import deque
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from core.config import get_scan_profile
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.schemas import ServiceEndpoint, TargetScope

_VALID_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
_JS_ROUTE_RE = re.compile(r"""["'`](\/(?:api|v[1-9]|graphql|auth|admin|users?|orders?|internal)[a-zA-Z0-9_\-/{}.]{0,80})["'`]""")


class SurfaceMapperAgent:
    """Specialist agent that maps attack surfaces, parameters, and application routes."""

    COMMON_FUZZ_PATHS = [
        "/api/users",
        "/api/user/profile",
        "/api/items",
        "/api/search",
        "/api/echo",
        "/api/orders",
        "/api/order/checkout",
        "/api/transfer",
        "/api/data",
        "/api/fetch",
        "/api/view",
        "/api/redirect",
        "/api/render",
        "/api/ping",
        "/api/admin/config",
        "/api/login",
        "/api/auth/token",
        "/api/ai/chat",
        "/api/ai/vulnerable-tool",
        "/api/ai/sandboxed-tool",
        "/graphql",
        "/api/graphql",
        "/dashboard",
        "/upload",
        "/docs",
        "/openapi.json",
    ]

    DEEP_FUZZ_PATHS = [
        "/api/v1",
        "/api/v2",
        "/api/v1/users",
        "/api/v2/users",
        "/api/v1/admin",
        "/api/v1/search",
        "/api/config",
        "/api/status",
        "/api/health",
        "/api/metrics",
        "/api/debug",
        "/api/internal",
        "/api/backup",
        "/api/export",
        "/api/import",
        "/api/upload",
        "/api/download",
        "/api/settings",
        "/api/keys",
        "/api/secrets",
        "/api/profile",
        "/api/account",
        "/api/invoices",
        "/api/payments",
        "/api/exec",
        "/api/cmd",
        "/api/lookup",
        "/admin",
        "/admin/users",
        "/admin/logs",
        "/admin/config",
        "/internal",
        "/metrics",
        "/status",
        "/health",
        "/swagger",
        "/redoc",
        "/api-docs",
        "/graphql/console",
    ]

    INTENSIVE_FUZZ_PATHS = [
        "/api/v3",
        "/api/v1/auth",
        "/api/v2/admin",
        "/api/internal/status",
        "/api/system/info",
        "/api/admin/audit",
        "/admin/settings",
        "/admin/audit",
        "/console",
        "/graphiql",
        "/playground",
        "/v1/models",
        "/v1/chat/completions",
        "/mcp",
        "/.well-known/openid-configuration",
        "/.well-known/security.txt",
        "/crossdomain.xml",
        "/clientaccesspolicy.xml",
    ]

    def __init__(
        self,
        scope: TargetScope,
        vault: EvidenceVault,
        brain: AIBrain,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.scope = scope
        self.vault = vault
        self.brain = brain
        self.transport = transport

    def get_client(self, timeout: float = 3.0) -> httpx.AsyncClient:
        if self.transport:
            return httpx.AsyncClient(transport=self.transport, verify=False, timeout=timeout)
        return httpx.AsyncClient(verify=False, timeout=timeout)

    def _is_in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        target_host = (urlparse(self.scope.target_url).hostname or "").lower()
        host = (parsed.hostname or "").lower()
        if host and target_host and host != target_host:
            if not self.scope.allowed_domains:
                return False
            allowed = {d.lower() for d in self.scope.allowed_domains}
            if host not in allowed and not any(host.endswith(f".{d}") for d in allowed):
                return False
        path_lower = (parsed.path or "/").lower()
        for ex in self.scope.excluded_paths:
            if ex and path_lower.startswith(ex.lower()):
                return False
        return True

    def _categorize_endpoint(self, url: str) -> str:
        u = url.lower()
        if any(x in u for x in ["login", "token", "auth", "oauth", "session", "logout"]):
            return "AUTH"
        elif any(x in u for x in ["admin", "dashboard", "manage", "root", "config"]):
            return "ADMIN"
        elif any(x in u for x in ["upload", "export", "download", "file", "view"]):
            return "DATA"
        elif any(x in u for x in ["/api/", "openapi", "graphql", "swagger", "echo", "search", "fetch", "chat", "ai"]):
            return "API"
        elif any(u.endswith(ext) or ext in u for ext in [
            ".css", ".js", ".png", ".jpg", ".jpeg", ".ico", ".svg", ".gif",
            ".txt", ".xml", ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp",
            "robots.txt", "sitemap.xml", "favicon.ico",
        ]):
            return "STATIC"
        return "GENERAL"

    def _merge_endpoint(
        self,
        discovered_map: Dict[str, ServiceEndpoint],
        url: str,
        method: str,
        params: List[str],
        auth_required: bool = False,
        content_type: Optional[str] = None,
    ):
        clean_url = url.split("#")[0].split("?")[0]
        m = method.upper()
        key = f"{m}:{clean_url}"
        if key in discovered_map:
            existing = discovered_map[key]
            for p in params:
                if p and p not in existing.parameters:
                    existing.parameters.append(p)
            if content_type and not existing.content_type:
                existing.content_type = content_type
            return
        discovered_map[key] = ServiceEndpoint(
            url=clean_url,
            method=m,
            parameters=list(dict.fromkeys(p for p in params if p)),
            auth_required=auth_required,
            content_type=content_type,
            surface_category=self._categorize_endpoint(clean_url),
        )

    def _extract_openapi_request_body_params(self, meta: dict, spec: dict) -> Tuple[List[str], Optional[str]]:
        """Extracts JSON / form property names from OpenAPI 3 requestBody (including $ref)."""
        req_body = meta.get("requestBody")
        if not isinstance(req_body, dict):
            return [], None
        content = req_body.get("content", {})
        if not isinstance(content, dict):
            return [], None

        params: List[str] = []
        ctype: Optional[str] = None
        for ct_key in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data"):
            media = content.get(ct_key)
            if not isinstance(media, dict):
                continue
            ctype = ct_key
            schema = media.get("schema", {})
            if "$ref" in schema and isinstance(schema["$ref"], str):
                ref_parts = schema["$ref"].lstrip("#/").split("/")
                resolved = spec
                for part in ref_parts:
                    resolved = resolved.get(part, {}) if isinstance(resolved, dict) else {}
                schema = resolved if isinstance(resolved, dict) else {}
            props = schema.get("properties", {})
            if isinstance(props, dict):
                params.extend(props.keys())
            break
        return params, ctype

    def _extract_js_routes(self, base_url: str, js_text: str) -> List[str]:
        routes: List[str] = []
        for match in _JS_ROUTE_RE.findall(js_text):
            if "{{" in match or "{" in match:
                continue
            routes.append(f"{base_url.rstrip('/')}{match}")
        return list(dict.fromkeys(routes))

    async def _fuzz_path(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        route: str,
        spa_baseline_hash: Optional[str] = None,
        spa_baseline_len: Optional[int] = None,
    ) -> Optional[ServiceEndpoint]:
        fuzz_url = f"{base_url}{route}"
        if not self._is_in_scope(fuzz_url):
            return None
        try:
            res = await client.get(fuzz_url)
            if res.status_code in [200, 201, 301, 302, 401, 403, 405]:
                if res.status_code == 200 and spa_baseline_hash is not None:
                    res_body_clean = res.text.strip()
                    res_hash = hashlib.md5(res_body_clean.encode()).hexdigest()
                    if res_hash == spa_baseline_hash:
                        return None
                    if spa_baseline_len and abs(len(res_body_clean) - spa_baseline_len) < 80:
                        lower_text = res_body_clean.lower()
                        if any(k in lower_text for k in ["create-react-app", '<div id="root"', '<div id="app"', 'content="web site created']):
                            return None
                    if route.startswith("/api/") and "text/html" in res.headers.get("content-type", "").lower():
                        lower_text = res_body_clean.lower()
                        if any(k in lower_text for k in ["create-react-app", '<div id="root"', '<div id="app"', 'content="web site created']):
                            return None

                parsed = urlparse(fuzz_url)
                params = list(parse_qs(parsed.query).keys())
                if not params:
                    if "search" in route:
                        params = ["q"]
                    elif "user" in route or "order" in route:
                        params = ["id"]
                    elif "echo" in route:
                        params = ["name"]
                    elif "fetch" in route:
                        params = ["url"]
                    elif "redirect" in route:
                        params = ["url", "next", "redirect"]
                    elif "view" in route:
                        params = ["file"]
                    elif "ping" in route:
                        params = ["host", "cmd"]
                    elif "render" in route:
                        params = ["name", "template"]
                    elif "chat" in route or "ai" in route:
                        params = ["prompt"]

                return ServiceEndpoint(
                    url=fuzz_url.split("?")[0],
                    method="GET",
                    parameters=params,
                    auth_required=(res.status_code in [401, 403]),
                    surface_category=self._categorize_endpoint(fuzz_url),
                )
        except Exception:
            pass
        return None

    async def execute(self, initial_endpoints: List[ServiceEndpoint]) -> List[ServiceEndpoint]:
        discovered_map: Dict[str, ServiceEndpoint] = {}
        for ep in initial_endpoints:
            self._merge_endpoint(
                discovered_map,
                ep.url,
                ep.method,
                list(ep.parameters),
                auth_required=ep.auth_required,
                content_type=ep.content_type,
            )

        profile = get_scan_profile(self.scope.safe_mode, self.scope.scan_mode)
        max_depth = max(1, min(self.scope.max_depth or 3, profile["max_depth_cap"]))
        max_crawl_urls = profile["max_crawl_urls"]
        max_js_bundles = profile["max_js_bundles"]
        visited_urls: Set[str] = set()
        js_urls_to_scan: Set[str] = set()

        async with self.get_client(timeout=profile["probe_timeout"]) as client:
            base_url = self.scope.target_url.rstrip("/")

            # 0. Calibrate Soft-404 / Catch-all Baseline
            spa_baseline_hash = None
            spa_baseline_len = None
            try:
                canary_path = f"/_vapt_canary_soft404_{hashlib.md5(base_url.encode()).hexdigest()[:8]}"
                canary_res = await client.get(f"{base_url}{canary_path}")
                if canary_res.status_code == 200 and len(canary_res.text.strip()) > 50:
                    spa_baseline_hash = hashlib.md5(canary_res.text.strip().encode()).hexdigest()
                    spa_baseline_len = len(canary_res.text.strip())
            except Exception:
                pass

            # 1. Check OpenAPI / Swagger JSON concurrently (paths + query params + requestBody props)
            openapi_tasks = [
                client.get(f"{base_url}/openapi.json"),
                client.get(f"{base_url}/api/v1/openapi.json"),
                client.get(f"{base_url}/swagger.json"),
            ]
            openapi_results = await asyncio.gather(*openapi_tasks, return_exceptions=True)

            for res in openapi_results:
                if isinstance(res, httpx.Response) and res.status_code == 200:
                    if "text/html" in res.headers.get("content-type", "").lower() or "<!doctype html" in res.text.lower():
                        continue
                    try:
                        spec = res.json()
                        if not isinstance(spec, dict):
                            continue
                        for path, methods in spec.get("paths", {}).items():
                            if not isinstance(methods, dict):
                                continue
                            # Replace template path params like {id} with a probe value for discovery
                            concrete_path = re.sub(r"\{[^/}]+\}", "1", path)
                            full_ep_url = f"{base_url}{concrete_path}"
                            if not self._is_in_scope(full_ep_url):
                                continue
                            for m, meta in methods.items():
                                if m.lower() not in _VALID_HTTP_METHODS or not isinstance(meta, dict):
                                    continue
                                params = [p.get("name") for p in meta.get("parameters", []) if isinstance(p, dict) and "name" in p]
                                body_params, ctype = self._extract_openapi_request_body_params(meta, spec)
                                params.extend(body_params)
                                self._merge_endpoint(discovered_map, full_ep_url, m.upper(), params, content_type=ctype)
                    except Exception:
                        pass

            # 2. Multi-hop BFS spidering up to scope.max_depth (capped at max_crawl_urls)
            queue: deque = deque()
            for ep in initial_endpoints:
                if ep.surface_category != "STATIC" and self._is_in_scope(ep.url):
                    queue.append((ep.url, 0))

            while queue and len(visited_urls) < max_crawl_urls:
                batch: List[Tuple[str, int]] = []
                while queue and len(batch) < 8 and len(visited_urls) + len(batch) < max_crawl_urls:
                    u, depth = queue.popleft()
                    clean_u = u.split("#")[0].split("?")[0]
                    if clean_u in visited_urls or not self._is_in_scope(clean_u):
                        continue
                    visited_urls.add(clean_u)
                    batch.append((u, depth))

                if not batch:
                    break

                responses = await asyncio.gather(*(client.get(u) for u, _ in batch), return_exceptions=True)
                for (ep_url, depth), res in zip(batch, responses):
                    if not isinstance(res, httpx.Response) or res.status_code != 200:
                        continue
                    ctype = res.headers.get("content-type", "").lower()
                    if "text/html" not in ctype:
                        continue
                    try:
                        soup = BeautifulSoup(res.text, "html.parser")
                        # Inline script route extraction
                        for sc in soup.find_all("script"):
                            if sc.get("src"):
                                src_url = urljoin(ep_url, sc["src"])
                                if self._is_in_scope(src_url) and len(js_urls_to_scan) < max_js_bundles:
                                    js_urls_to_scan.add(src_url)
                            elif sc.string:
                                for route_url in self._extract_js_routes(base_url, sc.string):
                                    self._merge_endpoint(discovered_map, route_url, "GET", [])

                        for a in soup.find_all("a", href=True):
                            full_url = urljoin(ep_url, a["href"])
                            if not self._is_in_scope(full_url):
                                continue
                            parsed = urlparse(full_url)
                            params = list(parse_qs(parsed.query).keys())
                            self._merge_endpoint(discovered_map, full_url, "GET", params)
                            if depth + 1 < max_depth and self._categorize_endpoint(full_url) != "STATIC":
                                queue.append((full_url, depth + 1))

                        for form in soup.find_all("form"):
                            form_url = urljoin(ep_url, form.get("action", ""))
                            if not self._is_in_scope(form_url):
                                continue
                            method = form.get("method", "GET").upper()
                            inputs = [
                                inp.get("name")
                                for inp in form.find_all(["input", "textarea", "select"])
                                if inp.get("name")
                            ]
                            self._merge_endpoint(discovered_map, form_url, method, inputs)
                    except Exception:
                        continue

            # 2b. Scan linked JS bundles for hidden API routes
            if js_urls_to_scan:
                js_resps = await asyncio.gather(*(client.get(u) for u in js_urls_to_scan), return_exceptions=True)
                for res in js_resps:
                    if isinstance(res, httpx.Response) and res.status_code == 200:
                        for route_url in self._extract_js_routes(base_url, res.text[:200_000]):
                            if self._is_in_scope(route_url):
                                self._merge_endpoint(discovered_map, route_url, "GET", [])

            # 3. Fuzz common route patterns concurrently with soft-404 baseline protection
            fuzz_paths = list(self.COMMON_FUZZ_PATHS)
            if not self.scope.safe_mode:
                fuzz_paths.extend(p for p in self.DEEP_FUZZ_PATHS if p not in fuzz_paths)
            if self.scope.scan_mode == "intensive":
                fuzz_paths.extend(p for p in self.INTENSIVE_FUZZ_PATHS if p not in fuzz_paths)
            fuzz_tasks = [
                self._fuzz_path(
                    client,
                    base_url,
                    r,
                    spa_baseline_hash=spa_baseline_hash,
                    spa_baseline_len=spa_baseline_len,
                )
                for r in fuzz_paths
            ]
            fuzz_results = await asyncio.gather(*fuzz_tasks, return_exceptions=True)
            for res in fuzz_results:
                if isinstance(res, ServiceEndpoint):
                    self._merge_endpoint(
                        discovered_map,
                        res.url,
                        res.method,
                        list(res.parameters),
                        auth_required=res.auth_required,
                    )

        return list(discovered_map.values())
