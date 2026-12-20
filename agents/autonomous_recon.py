"""
Intensive-Only Autonomous Recon Harvester (3rd Mode).
Harvests hidden same-origin endpoints and configuration clues from:
  - /robots.txt (Disallow / Allow directives)
  - /sitemap.xml (<loc> entries)
  - /.well-known/openid-configuration (OIDC endpoints & insecure config checks)
  - /actuator/mappings (Spring Boot registered route paths)
  - Linked JavaScript source maps (//# sourceMappingURL=... -> *.js.map exposure)
  - Server / X-Powered-By exact-version disclosure banners
"""

import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse
import httpx

from agents.base_agent import BaseAgent
from core.cvss_engine import CVSSEngine
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.schemas import ConfidenceLevel, ServiceEndpoint, TargetScope, VulnerabilityFinding

_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_ROBOTS_PATH_RE = re.compile(r"(?im)^(?:Disallow|Allow)\s*:\s*(/\S*)")
_SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"`]+)")
_VERSION_RE = re.compile(r"[A-Za-z][A-Za-z0-9._\-]{1,24}/\d+\.\d+(?:\.\d+)?")
_ACTUATOR_PATH_RE = re.compile(r"\[(/[a-zA-Z0-9_\-/{}.]+)\]")


class AutonomousReconHarvester(BaseAgent):
    """Intensive-only recon expander feeding discovered routes back into the Asset Graph."""

    def __init__(
        self,
        scope: TargetScope,
        vault: EvidenceVault,
        brain: AIBrain,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        governor: Optional[Any] = None,
    ):
        super().__init__("AutonomousReconHarvester", scope, vault, brain, transport=transport, governor=governor)

    def _categorize(self, url: str) -> str:
        u = url.lower()
        if any(x in u for x in ("login", "token", "auth", "oauth", "openid", "jwks", "session")):
            return "AUTH"
        if any(x in u for x in ("admin", "manage", "console", "dashboard", "internal", "actuator")):
            return "ADMIN"
        if any(x in u for x in ("/api/", "/v1/", "/v2/", "/v3/", "graphql", "mcp", "chat", "/ai")):
            return "API"
        return "GENERAL"

    async def execute(self, endpoints: List[ServiceEndpoint]) -> List[VulnerabilityFinding]:
        # Primary API is harvest(); keep execute() compatible with BaseAgent
        _, findings = await self.harvest(endpoints)
        return findings

    async def harvest(
        self, existing_endpoints: List[ServiceEndpoint]
    ) -> Tuple[List[ServiceEndpoint], List[VulnerabilityFinding]]:
        base_url = self.scope.target_url.rstrip("/")
        is_https = base_url.lower().startswith("https://")
        known_urls: Set[str] = {ep.url.split("?")[0] for ep in existing_endpoints}
        new_endpoints: List[ServiceEndpoint] = []
        findings: List[VulnerabilityFinding] = []

        def _add_ep(raw_url: str, method: str = "GET"):
            full = urljoin(base_url + "/", raw_url).split("#")[0].split("?")[0]
            if not self.is_in_scope(full):
                return
            if full.lower().endswith((".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2")):
                return
            if full in known_urls:
                return
            known_urls.add(full)
            new_endpoints.append(ServiceEndpoint(
                url=full,
                method=method,
                surface_category=self._categorize(full),
            ))

        async with self.get_client(timeout=6.0) as client:
            # 1. Server / X-Powered-By exact-version disclosure (Informational / CWE-200)
            root_res = await self._send_request(client, "GET", base_url, timeout=5.0)
            if root_res is not None:
                disclosed = []
                for hdr in ("server", "x-powered-by"):
                    val = root_res.headers.get(hdr, "")
                    if val and _VERSION_RE.search(val):
                        disclosed.append(f"{hdr}: {val}")
                if disclosed:
                    evidence = self.record_finding_evidence(
                        method="GET",
                        url=base_url,
                        status_code=root_res.status_code,
                        payload="Banner / Version Header Audit",
                        response_body="\n".join(disclosed),
                    )
                    cvss = CVSSEngine.create_metrics(av="N", ac="H", pr="N", ui="N", s="U", c="N", i="N", a="N")
                    findings.append(VulnerabilityFinding(
                        finding_id=f"VULN-VER-{len(findings)+1:03d}",
                        title="Server Technology Version Disclosure",
                        severity=cvss.severity,
                        category="VERSION_DISCLOSURE",
                        owasp_top10="A05:2021-Security Misconfiguration",
                        cwe_id="CWE-200",
                        affected_url=base_url,
                        http_method="GET",
                        affected_parameter="Server / X-Powered-By",
                        cvss=cvss,
                        confidence=ConfidenceLevel.CERTAIN,
                        description=f"HTTP headers reveal exact software versions: {'; '.join(disclosed)}.",
                        plain_english_summary="The server advertises exact software versions, making it easier for attackers to look up known flaws.",
                        where_is_the_flaw=f"Response headers on '{base_url}'.",
                        how_attacker_exploits="1. Read Server/X-Powered-By headers.\n2. Match version numbers against public CVE databases.",
                        real_world_impact="Reconnaissance aid for targeted exploit selection.",
                        reproduction_steps=[f"curl -s -I '{base_url}'"],
                        kali_manual_verification=f"curl -s -I '{base_url}' | grep -iE '^(server|x-powered-by):'",
                        evidence=evidence,
                        remediation_advice="Suppress exact version tokens from Server and X-Powered-By response headers.",
                        discovered_by_agent=self.name,
                        reasoning_mode="heuristic",
                        verified_by_gate=False,
                    ))

            # 2. /robots.txt route harvesting
            robots_res = await self._send_request(client, "GET", f"{base_url}/robots.txt", timeout=4.0)
            if robots_res is not None and robots_res.status_code == 200 and "<!doctype html" not in robots_res.text.lower():
                for path in _ROBOTS_PATH_RE.findall(robots_res.text):
                    clean_path = path.replace("*", "").rstrip("$")
                    if clean_path and clean_path != "/":
                        _add_ep(clean_path)

            # 3. /sitemap.xml route harvesting
            sm_res = await self._send_request(client, "GET", f"{base_url}/sitemap.xml", timeout=4.0)
            if sm_res is not None and sm_res.status_code == 200 and "<urlset" in sm_res.text.lower():
                for loc in _SITEMAP_LOC_RE.findall(sm_res.text)[:100]:
                    if urlparse(loc).netloc == urlparse(base_url).netloc:
                        _add_ep(loc)

            # 4. /.well-known/openid-configuration harvesting + OIDC security audit
            oidc_url = f"{base_url}/.well-known/openid-configuration"
            oidc_res = await self._send_request(client, "GET", oidc_url, timeout=4.0)
            if oidc_res is not None and oidc_res.status_code == 200 and '"issuer"' in oidc_res.text.lower():
                try:
                    oidc = oidc_res.json()
                    for k in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "revocation_endpoint"):
                        val = oidc.get(k)
                        if isinstance(val, str):
                            if urlparse(val).netloc == urlparse(base_url).netloc:
                                _add_ep(val)

                    issues = []
                    algs = oidc.get("id_token_signing_alg_values_supported", [])
                    if isinstance(algs, list) and any(str(a).lower() == "none" for a in algs):
                        issues.append("id_token_signing_alg_values_supported includes 'none'")
                    if is_https:
                        for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                            val = str(oidc.get(k, ""))
                            if val.startswith("http://"):
                                issues.append(f"{k} uses plaintext HTTP ({val})")
                    if issues:
                        evidence = self.record_finding_evidence(
                            method="GET",
                            url=oidc_url,
                            status_code=oidc_res.status_code,
                            payload="GET /.well-known/openid-configuration",
                            response_body=oidc_res.text,
                        )
                        cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="N")
                        findings.append(VulnerabilityFinding(
                            finding_id=f"VULN-OIDC-{len(findings)+1:03d}",
                            title="Insecure OpenID Connect (OIDC) Discovery Configuration",
                            severity=cvss.severity,
                            category="OIDC_MISCONFIG",
                            owasp_top10="A07:2021-Identification and Authentication Failures",
                            cwe_id="CWE-347",
                            affected_url=oidc_url,
                            http_method="GET",
                            affected_parameter="openid-configuration",
                            cvss=cvss,
                            confidence=ConfidenceLevel.CERTAIN,
                            description=f"OIDC discovery document reports insecure settings: {'; '.join(issues)}.",
                            plain_english_summary="The login configuration advertises unsigned tokens or unencrypted login URLs.",
                            where_is_the_flaw=f"OIDC metadata at '{oidc_url}'.",
                            how_attacker_exploits="1. Fetch /.well-known/openid-configuration.\n2. Abuse unsigned 'none' algorithm or plaintext OAuth endpoints.",
                            real_world_impact="Token forgery or credential interception.",
                            reproduction_steps=[f"GET {oidc_url}"],
                            kali_manual_verification=f"curl -s '{oidc_url}'",
                            evidence=evidence,
                            remediation_advice="Remove 'none' from supported signing algorithms and enforce HTTPS across all OIDC endpoints.",
                            discovered_by_agent=self.name,
                            reasoning_mode="heuristic",
                            verified_by_gate=False,
                        ))
                except Exception:
                    pass

            # 5. /actuator/mappings harvesting
            act_res = await self._send_request(client, "GET", f"{base_url}/actuator/mappings", timeout=4.0)
            if act_res is not None and act_res.status_code == 200 and '"contexts"' in act_res.text.lower():
                for path in _ACTUATOR_PATH_RE.findall(act_res.text)[:100]:
                    if "{" not in path:
                        _add_ep(path)

            # 6. JS Source Map exposure detection (//# sourceMappingURL=...)
            if root_res is not None and "text/html" in root_res.headers.get("content-type", "").lower():
                js_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', root_res.text, re.IGNORECASE)
                for src in js_srcs[:15]:
                    js_url = urljoin(base_url + "/", src)
                    if not self.is_in_scope(js_url):
                        continue
                    js_res = await self._send_request(client, "GET", js_url, timeout=4.0)
                    if js_res is None or js_res.status_code != 200:
                        continue
                    m = _SOURCEMAP_RE.search(js_res.text[-500:])
                    if not m:
                        continue
                    map_ref = m.group(1).strip()
                    if map_ref.startswith("data:"):
                        continue
                    map_url = urljoin(js_url, map_ref)
                    if not self.is_in_scope(map_url):
                        continue
                    map_res = await self._send_request(client, "GET", map_url, timeout=4.0)
                    if map_res is not None and map_res.status_code == 200 and '"mappings"' in map_res.text and '"sources"' in map_res.text:
                        evidence = self.record_finding_evidence(
                            method="GET",
                            url=map_url,
                            status_code=map_res.status_code,
                            payload=f"GET {map_url}",
                            response_body=map_res.text,
                        )
                        cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="N", s="U", c="L", i="N", a="N")
                        findings.append(VulnerabilityFinding(
                            finding_id=f"VULN-MAP-{len(findings)+1:03d}",
                            title=f"Exposed JavaScript Source Map ({map_ref})",
                            severity=cvss.severity,
                            category="SOURCE_MAP",
                            owasp_top10="A05:2021-Security Misconfiguration",
                            cwe_id="CWE-540",
                            affected_url=map_url,
                            http_method="GET",
                            affected_parameter=map_ref,
                            cvss=cvss,
                            confidence=ConfidenceLevel.CERTAIN,
                            description="Production JavaScript source map is publicly downloadable, exposing original source code and internal API routes.",
                            plain_english_summary="The website accidentally shipped the unminified blueprint of its frontend code, letting attackers read internal routes and logic.",
                            where_is_the_flaw=f"Source map file at '{map_url}'.",
                            how_attacker_exploits=f"1. Read sourceMappingURL in `{js_url}`.\n2. Download `{map_url}` to reconstruct source files.",
                            real_world_impact="Full frontend source code disclosure and easier discovery of hidden APIs.",
                            reproduction_steps=[f"GET {map_url}", "Verify JSON keys 'sources' and 'mappings'"],
                            kali_manual_verification=f"curl -s -i '{map_url}' | head -c 500",
                            evidence=evidence,
                            remediation_advice="Stop publishing .js.map files to production web roots or restrict access to internal error-tracking tools.",
                            discovered_by_agent=self.name,
                            reasoning_mode="heuristic",
                            verified_by_gate=False,
                        ))

        return new_endpoints, findings
