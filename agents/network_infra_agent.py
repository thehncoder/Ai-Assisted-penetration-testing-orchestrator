"""
Wave 3: Infrastructure, Network & Configuration Specialist Agent.
Probes for CORS misconfigurations (arbitrary & null origin), security hardening headers
(incl. HSTS/Referrer-Policy/Permissions-Policy), insecure cookie flags, TRACE/XST reflection,
exposed sensitive files/dotfiles (/.env, /.git/HEAD, /actuator/env, /phpinfo.php, etc.),
verbose stack traces/leaked secrets, and directory path traversal.
"""

import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlencode
import httpx

from agents.base_agent import BaseAgent
from core.config import get_scan_profile
from core.cvss_engine import CVSSEngine
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.schemas import ConfidenceLevel, ServiceEndpoint, TargetScope, VulnerabilityFinding

_SENSITIVE_FILES: List[Tuple[str, str, str, re.Pattern]] = [
    (
        "/.env",
        "Exposed Environment Configuration File (/.env)",
        "CWE-538",
        re.compile(r"(?m)^(DB_PASSWORD|DB_HOST|SECRET_KEY|APP_KEY|DATABASE_URL|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|JWT_SECRET)\s*=", re.IGNORECASE),
    ),
    (
        "/.git/HEAD",
        "Exposed Git Repository Metadata (/.git/HEAD)",
        "CWE-527",
        re.compile(r"^(ref:\s+refs/heads/[A-Za-z0-9._/\-]+|[0-9a-f]{40})\s*$", re.MULTILINE),
    ),
    (
        "/.git/config",
        "Exposed Git Repository Config (/.git/config)",
        "CWE-527",
        re.compile(r"\[core\].*repositoryformatversion", re.DOTALL | re.IGNORECASE),
    ),
    (
        "/actuator/env",
        "Exposed Spring Boot Actuator Environment (/actuator/env)",
        "CWE-215",
        re.compile(r'"propertySources"\s*:.*"activeProfiles"\s*:', re.DOTALL),
    ),
    (
        "/phpinfo.php",
        "Exposed PHP Info Diagnostic Page (/phpinfo.php)",
        "CWE-200",
        re.compile(r"(<title>phpinfo\(\)</title>|PHP Version\s+\d+\.\d+)", re.IGNORECASE),
    ),
    (
        "/server-status",
        "Exposed Apache Server Status Page (/server-status)",
        "CWE-200",
        re.compile(r"Apache Server Status.*Total accesses", re.DOTALL | re.IGNORECASE),
    ),
    (
        "/debug/vars",
        "Exposed Go expvar Debug Endpoint (/debug/vars)",
        "CWE-215",
        re.compile(r'"cmdline"\s*:.*"memstats"\s*:', re.DOTALL),
    ),
]

_DEEP_SENSITIVE_FILES: List[Tuple[str, str, str, re.Pattern]] = [
    (
        "/.env.local",
        "Exposed Local Environment File (/.env.local)",
        "CWE-538",
        re.compile(r"(?m)^(DB_PASSWORD|SECRET_KEY|APP_KEY|DATABASE_URL|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|JWT_SECRET)\s*=", re.IGNORECASE),
    ),
    (
        "/.env.production",
        "Exposed Production Environment File (/.env.production)",
        "CWE-538",
        re.compile(r"(?m)^(DB_PASSWORD|SECRET_KEY|APP_KEY|DATABASE_URL|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|JWT_SECRET)\s*=", re.IGNORECASE),
    ),
    (
        "/.env.backup",
        "Exposed Backup Environment File (/.env.backup)",
        "CWE-538",
        re.compile(r"(?m)^(DB_PASSWORD|SECRET_KEY|APP_KEY|DATABASE_URL|AWS_SECRET_ACCESS_KEY|JWT_SECRET)\s*=", re.IGNORECASE),
    ),
    (
        "/backup.sql",
        "Exposed SQL Database Backup (/backup.sql)",
        "CWE-530",
        re.compile(r"(CREATE TABLE|INSERT INTO|PostgreSQL database dump|MySQL dump)", re.IGNORECASE),
    ),
    (
        "/dump.sql",
        "Exposed SQL Database Dump (/dump.sql)",
        "CWE-530",
        re.compile(r"(CREATE TABLE|INSERT INTO|PostgreSQL database dump|MySQL dump)", re.IGNORECASE),
    ),
    (
        "/config.json",
        "Exposed Configuration JSON (/config.json)",
        "CWE-538",
        re.compile(r'"(?:db_password|secret_key|api_key|database_url|jwt_secret)"\s*:', re.IGNORECASE),
    ),
    (
        "/web.config",
        "Exposed IIS Configuration (/web.config)",
        "CWE-538",
        re.compile(r"<configuration>.*<(system\.web|connectionStrings)", re.DOTALL | re.IGNORECASE),
    ),
    (
        "/.htaccess",
        "Exposed Apache Access Control File (/.htaccess)",
        "CWE-538",
        re.compile(r"(RewriteEngine|AuthUserFile|Require\s+all|Deny\s+from)", re.IGNORECASE),
    ),
    (
        "/actuator/mappings",
        "Exposed Spring Boot Route Mappings (/actuator/mappings)",
        "CWE-215",
        re.compile(r'"contexts"\s*:.*"dispatcherServlets"', re.DOTALL),
    ),
    (
        "/server-info",
        "Exposed Apache Server Info (/server-info)",
        "CWE-200",
        re.compile(r"Apache Server Information", re.IGNORECASE),
    ),
]

_INTENSIVE_SENSITIVE_FILES: List[Tuple[str, str, str, re.Pattern]] = [
    (
        "/.well-known/openid-configuration",
        "OpenID Connect Discovery Metadata (/.well-known/openid-configuration)",
        "CWE-200",
        re.compile(r'"issuer"\s*:.*"authorization_endpoint"\s*:', re.DOTALL),
    ),
    (
        "/package.json",
        "Exposed Node.js Manifest (/package.json)",
        "CWE-200",
        re.compile(r'"dependencies"\s*:\s*\{', re.DOTALL),
    ),
    (
        "/composer.json",
        "Exposed PHP Composer Manifest (/composer.json)",
        "CWE-200",
        re.compile(r'"require"\s*:\s*\{', re.DOTALL),
    ),
    (
        "/requirements.txt",
        "Exposed Python Dependencies (/requirements.txt)",
        "CWE-200",
        re.compile(r"(?m)^(fastapi|django|flask|requests|pydantic|sqlalchemy)[=<>!~]", re.IGNORECASE),
    ),
    (
        "/Dockerfile",
        "Exposed Dockerfile (/Dockerfile)",
        "CWE-200",
        re.compile(r"(?m)^FROM\s+\S+"),
    ),
    (
        "/docker-compose.yml",
        "Exposed Docker Compose Config (/docker-compose.yml)",
        "CWE-200",
        re.compile(r"(?m)^services\s*:", re.MULTILINE),
    ),
    (
        "/.git/logs/HEAD",
        "Exposed Git Commit Log (/.git/logs/HEAD)",
        "CWE-527",
        re.compile(r"[0-9a-f]{40}\s+[0-9a-f]{40}\s+"),
    ),
]

_STACK_OR_SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("Python Traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("Django Debug Mode", re.compile(r"You're seeing this error because you have\s*<code>DEBUG\s*=\s*True</code>", re.IGNORECASE)),
    ("Node/Express Stack Trace", re.compile(r"at\s+[A-Za-z0-9_$.]+\s+\(/[^)]+\.(?:js|ts):\d+:\d+\)")),
]


class NetworkInfraAgent(BaseAgent):
    """Specialist agent targeting Infrastructure, Configuration, Exposure, and Path Traversal flaws."""

    def __init__(
        self,
        scope: TargetScope,
        vault: EvidenceVault,
        brain: AIBrain,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        super().__init__("NetworkInfraAgent", scope, vault, brain, transport=transport)

    async def execute(self, endpoints: List[ServiceEndpoint]) -> List[VulnerabilityFinding]:
        findings: List[VulnerabilityFinding] = []
        base_url = self.scope.target_url.rstrip("/")
        is_https = base_url.lower().startswith("https://")

        is_deep = not self.scope.safe_mode
        is_intensive = self.scope.scan_mode == "intensive"
        profile = get_scan_profile(self.scope.safe_mode, self.scope.scan_mode)

        async with self.get_client(timeout=profile["probe_timeout"]) as client:
            # Test 1: Global Security Headers & Cookie Flags on Base Target
            res = await self._send_request(client, "GET", base_url)
            if res is not None:
                headers = {k.lower(): v for k, v in res.headers.items()}
                missing_headers = []
                if "content-security-policy" not in headers:
                    missing_headers.append("Content-Security-Policy (CSP)")
                if "x-frame-options" not in headers:
                    missing_headers.append("X-Frame-Options")
                if "x-content-type-options" not in headers:
                    missing_headers.append("X-Content-Type-Options")
                if "referrer-policy" not in headers:
                    missing_headers.append("Referrer-Policy")
                if is_https and "strict-transport-security" not in headers:
                    missing_headers.append("Strict-Transport-Security (HSTS)")

                if missing_headers:
                    evidence = self.record_finding_evidence(
                        method="GET",
                        url=base_url,
                        status_code=res.status_code,
                        payload="Header Audit Probe",
                        response_body="\n".join([f"{k}: {v}" for k, v in res.headers.items()]),
                    )
                    cvss = CVSSEngine.get_template_metrics("misconfig")
                    findings.append(VulnerabilityFinding(
                        finding_id=f"VULN-HDR-{len(findings)+1:03d}",
                        title=f"Missing Critical Security Hardening Headers: {', '.join(missing_headers)}",
                        severity=cvss.severity,
                        category="SECURITY_MISCONFIG",
                        owasp_top10="A05:2021-Security Misconfiguration",
                        cwe_id="CWE-16",
                        affected_url=base_url,
                        http_method="GET",
                        affected_parameter="HTTP Response Headers",
                        cvss=cvss,
                        confidence=ConfidenceLevel.CERTAIN,
                        description=f"Application omits defensive response headers: {', '.join(missing_headers)}.",
                        plain_english_summary="The server is missing browser security shield headers that prevent clickjacking, MIME-type confusion, referrer leakage, and protocol downgrades.",
                        where_is_the_flaw=f"HTTP response headers on '{base_url}'.",
                        how_attacker_exploits="1. Embed target inside an iframe for clickjacking.\n2. Abuse missing MIME/CSP/HSTS protections.",
                        real_world_impact="Clickjacking, MIME sniffing, and weakened defense-in-depth against XSS/MITM.",
                        reproduction_steps=[f"Send GET {base_url}", "Inspect response headers"],
                        kali_manual_verification=f"curl -s -I '{base_url}'",
                        evidence=evidence,
                        remediation_advice="Add CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and HSTS (HTTPS).",
                        remediation_code_sample='add_header X-Frame-Options "DENY" always;\nadd_header X-Content-Type-Options "nosniff" always;',
                        discovered_by_agent=self.name,
                        reasoning_mode="heuristic",
                        verified_by_gate=False,
                    ))

                # Test 1b: Insecure Cookie Flags
                set_cookies = res.headers.get_list("set-cookie")
                insecure_cookies = []
                for sc in set_cookies:
                    scl = sc.lower()
                    cookie_name = sc.split("=", 1)[0].strip()
                    missing_flags = []
                    if "httponly" not in scl:
                        missing_flags.append("HttpOnly")
                    if "samesite" not in scl:
                        missing_flags.append("SameSite")
                    if is_https and "secure" not in scl:
                        missing_flags.append("Secure")
                    if missing_flags:
                        insecure_cookies.append(f"{cookie_name} (missing: {', '.join(missing_flags)})")

                if insecure_cookies:
                    evidence = self.record_finding_evidence(
                        method="GET",
                        url=base_url,
                        status_code=res.status_code,
                        payload="Cookie Attribute Audit",
                        response_body="\n".join(set_cookies),
                    )
                    cvss = CVSSEngine.create_metrics(av="N", ac="H", pr="N", ui="R", s="U", c="L", i="L", a="N")
                    findings.append(VulnerabilityFinding(
                        finding_id=f"VULN-COOKIE-{len(findings)+1:03d}",
                        title="Insecure Cookie Security Attributes",
                        severity=cvss.severity,
                        category="COOKIE_SECURITY",
                        owasp_top10="A05:2021-Security Misconfiguration",
                        cwe_id="CWE-614",
                        affected_url=base_url,
                        http_method="GET",
                        affected_parameter="Set-Cookie",
                        cvss=cvss,
                        confidence=ConfidenceLevel.CERTAIN,
                        description=f"Cookies missing hardening flags: {'; '.join(insecure_cookies)}.",
                        plain_english_summary="Session cookies lack browser safety locks, making them easier to steal via scripts, CSRF, or unencrypted connections.",
                        where_is_the_flaw=f"Set-Cookie headers on '{base_url}'.",
                        how_attacker_exploits="1. Missing HttpOnly allows XSS to read document.cookie.\n2. Missing SameSite enables CSRF.\n3. Missing Secure risks plaintext transmission.",
                        real_world_impact="Session hijacking and cross-site request forgery.",
                        reproduction_steps=[f"Inspect Set-Cookie headers on {base_url}"],
                        kali_manual_verification=f"curl -s -I '{base_url}' | grep -i '^set-cookie:'",
                        evidence=evidence,
                        remediation_advice="Set HttpOnly, Secure (HTTPS), and SameSite=Lax/Strict on session cookies.",
                        remediation_code_sample="response.set_cookie('session', val, httponly=True, secure=True, samesite='lax')",
                        discovered_by_agent=self.name,
                        reasoning_mode="heuristic",
                        verified_by_gate=False,
                    ))

            # Test 2: CORS Misconfiguration (Arbitrary Origin + Null Origin Reflection)
            for test_origin in ("https://evil-attacker-domain.com", "null"):
                cors_res = await self._send_request(client, "GET", base_url, headers={"Origin": test_origin})
                if cors_res is None:
                    continue
                cors_h = {k.lower(): v for k, v in cors_res.headers.items()}
                allow_origin = cors_h.get("access-control-allow-origin", "")
                allow_creds = cors_h.get("access-control-allow-credentials", "").lower() == "true"

                vulnerable_cors = (
                    (allow_origin == "*" and allow_creds)
                    or (allow_origin == test_origin and (test_origin != "null" or allow_creds))
                )
                if vulnerable_cors:
                    evidence = self.record_finding_evidence(
                        method="GET",
                        url=base_url,
                        status_code=cors_res.status_code,
                        payload=f"Origin: {test_origin}",
                        response_body=f"Access-Control-Allow-Origin: {allow_origin}\nAccess-Control-Allow-Credentials: {allow_creds}",
                        headers={"Origin": test_origin},
                    )
                    cvss = CVSSEngine.get_template_metrics("cors")
                    label = "Null Origin" if test_origin == "null" else "Arbitrary Origin"
                    findings.append(VulnerabilityFinding(
                        finding_id=f"VULN-CORS-{len(findings)+1:03d}",
                        title=f"Permissive Cross-Origin Resource Sharing (CORS) — {label} Reflection",
                        severity=cvss.severity,
                        category="SECURITY_MISCONFIG",
                        owasp_top10="A05:2021-Security Misconfiguration",
                        cwe_id="CWE-942",
                        affected_url=base_url,
                        http_method="GET",
                        affected_parameter="Origin Header",
                        cvss=cvss,
                        confidence=ConfidenceLevel.CERTAIN,
                        description=f"CORS reflects Origin '{test_origin}' (credentials={allow_creds}), enabling cross-origin reads.",
                        plain_english_summary="The server allows untrusted websites (or sandboxed null origins) to read private authenticated API responses.",
                        where_is_the_flaw=f"CORS response headers on '{base_url}'.",
                        how_attacker_exploits=f"1. Send request with `Origin: {test_origin}`.\n2. Server mirrors origin in Access-Control-Allow-Origin.",
                        real_world_impact="Cross-origin theft of authenticated user data.",
                        reproduction_steps=[f"Send GET {base_url} with Origin: {test_origin}"],
                        kali_manual_verification=f"curl -s -i '{base_url}' -H 'Origin: {test_origin}' | grep -i 'access-control-allow'",
                        evidence=evidence,
                        remediation_advice="Enforce a strict allowlist of trusted origins; never reflect arbitrary origins or 'null' with credentials.",
                        remediation_code_sample='CORSMiddleware(app, allow_origins=["https://trusted.example.com"], allow_credentials=True)',
                        discovered_by_agent=self.name,
                        reasoning_mode="heuristic",
                        verified_by_gate=False,
                    ))
                    break

            # Test 2b: HTTP TRACE / Cross-Site Tracing (XST)
            trace_canary = "VAPT_TRACE_CANARY_8821"
            trace_res = await self._send_request(
                client,
                "TRACE",
                base_url,
                headers={"X-VAPT-Trace-Canary": trace_canary},
                timeout=3.0,
                follow_redirects=False,
            )
            if trace_res is not None and trace_res.status_code == 200 and trace_canary in trace_res.text:
                evidence = self.record_finding_evidence(
                    method="TRACE",
                    url=base_url,
                    status_code=trace_res.status_code,
                    payload=f"X-VAPT-Trace-Canary: {trace_canary}",
                    response_body=trace_res.text,
                    headers={"X-VAPT-Trace-Canary": trace_canary},
                )
                cvss = CVSSEngine.create_metrics(av="N", ac="H", pr="N", ui="R", s="U", c="L", i="N", a="N")
                findings.append(VulnerabilityFinding(
                    finding_id=f"VULN-TRACE-{len(findings)+1:03d}",
                    title="HTTP TRACE Method Enabled (Cross-Site Tracing / XST)",
                    severity=cvss.severity,
                    category="SECURITY_MISCONFIG",
                    owasp_top10="A05:2021-Security Misconfiguration",
                    cwe_id="CWE-693",
                    affected_url=base_url,
                    http_method="TRACE",
                    affected_parameter="HTTP Method",
                    cvss=cvss,
                    confidence=ConfidenceLevel.CERTAIN,
                    description="HTTP TRACE echoed custom request headers verbatim back in the response body.",
                    plain_english_summary="The server mirrors raw incoming HTTP requests back to callers, exposing sensitive headers if chained with client-side bugs.",
                    where_is_the_flaw=f"HTTP method handling on '{base_url}'.",
                    how_attacker_exploits="1. Issue HTTP TRACE request with diagnostic header.\n2. Confirm server reflects header value.",
                    real_world_impact="Diagnostic header/cookie disclosure and defense-in-depth weakness.",
                    reproduction_steps=[f"Send TRACE {base_url} with X-VAPT-Trace-Canary header"],
                    kali_manual_verification=f"curl -s -X TRACE -H 'X-VAPT-Trace-Canary: {trace_canary}' '{base_url}'",
                    evidence=evidence,
                    remediation_advice="Disable TRACE/TRACK HTTP methods at the web server or reverse proxy.",
                    remediation_code_sample="if ($request_method = TRACE) { return 405; }",
                    discovered_by_agent=self.name,
                    reasoning_mode="heuristic",
                    verified_by_gate=False,
                ))

            # Test 2c: Exposed Sensitive Files & Dotfiles (expanded wordlist in deep mode)
            sensitive_file_checks = list(_SENSITIVE_FILES)
            if is_deep:
                sensitive_file_checks.extend(_DEEP_SENSITIVE_FILES)
            if is_intensive:
                sensitive_file_checks.extend(_INTENSIVE_SENSITIVE_FILES)
            for path, title, cwe_id, pattern in sensitive_file_checks:
                file_url = f"{base_url}{path}"
                f_res = await self._send_request(client, "GET", file_url, timeout=profile["probe_timeout"], follow_redirects=False)
                if f_res is None or f_res.status_code != 200:
                    continue
                if "<!doctype html" in f_res.text.lower() and path not in ("/phpinfo.php", "/server-status", "/server-info"):
                    continue
                if any(w in f_res.text.lower() for w in ["just a moment...", "challenges.cloudflare.com", "cf-chl-widget"]):
                    continue
                if pattern.search(f_res.text):
                    evidence = self.record_finding_evidence(
                        method="GET",
                        url=file_url,
                        status_code=f_res.status_code,
                        payload=f"GET {path}",
                        response_body=f_res.text,
                    )
                    cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="N", a="N")
                    findings.append(VulnerabilityFinding(
                        finding_id=f"VULN-FILE-{len(findings)+1:03d}",
                        title=title,
                        severity=cvss.severity,
                        category="SENSITIVE_FILE",
                        owasp_top10="A05:2021-Security Misconfiguration",
                        cwe_id=cwe_id,
                        affected_url=file_url,
                        http_method="GET",
                        affected_parameter=path,
                        cvss=cvss,
                        confidence=ConfidenceLevel.CERTAIN,
                        description=f"Sensitive configuration or repository metadata file accessible anonymously at {path}.",
                        plain_english_summary="A private server configuration, source-code, or diagnostic file is publicly downloadable over the internet.",
                        where_is_the_flaw=f"Public web root serving '{file_url}'.",
                        how_attacker_exploits=f"1. Request `{file_url}`.\n2. Harvest exposed credentials, source history, or internal environment config.",
                        real_world_impact="Credential leak, source code disclosure, and full application compromise.",
                        reproduction_steps=[f"GET {file_url}", "Verify sensitive file signature in HTTP 200 response"],
                        kali_manual_verification=f"curl -s -i '{file_url}'",
                        evidence=evidence,
                        remediation_advice="Block public access to dotfiles, VCS directories, and internal diagnostic/actuator routes.",
                        remediation_code_sample="location ~ /\\.(env|git) { deny all; return 404; }",
                        discovered_by_agent=self.name,
                        reasoning_mode="heuristic",
                        verified_by_gate=False,
                    ))

            # Intensive (3rd Mode): HEAD-only check for dangerous heapdump exposure (never downloads body)
            if is_intensive:
                hd_url = f"{base_url}/actuator/heapdump"
                hd_res = await self._send_request(client, "HEAD", hd_url, timeout=profile["probe_timeout"], follow_redirects=False)
                if hd_res is not None and hd_res.status_code == 200 and "octet-stream" in hd_res.headers.get("content-type", "").lower():
                    evidence = self.record_finding_evidence(
                        method="HEAD",
                        url=hd_url,
                        status_code=hd_res.status_code,
                        payload="HEAD /actuator/heapdump",
                        response_body="\n".join(f"{k}: {v}" for k, v in hd_res.headers.items()),
                    )
                    cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="N", a="N")
                    findings.append(VulnerabilityFinding(
                        finding_id=f"VULN-HEAP-{len(findings)+1:03d}",
                        title="Exposed JVM Heapdump Endpoint (/actuator/heapdump)",
                        severity=cvss.severity,
                        category="SENSITIVE_FILE",
                        owasp_top10="A05:2021-Security Misconfiguration",
                        cwe_id="CWE-215",
                        affected_url=hd_url,
                        http_method="HEAD",
                        affected_parameter="/actuator/heapdump",
                        cvss=cvss,
                        confidence=ConfidenceLevel.CERTAIN,
                        description="HEAD check confirmed publicly accessible binary JVM heapdump endpoint.",
                        plain_english_summary="The server exposes a raw memory dump containing passwords, tokens, and session secrets.",
                        where_is_the_flaw=f"Spring Boot actuator route '{hd_url}'.",
                        how_attacker_exploits="1. Request HEAD /actuator/heapdump -> 200 application/octet-stream.",
                        real_world_impact="Critical disclosure of live runtime secrets and credentials.",
                        reproduction_steps=[f"HEAD {hd_url}"],
                        kali_manual_verification=f"curl -s -I '{hd_url}'",
                        evidence=evidence,
                        remediation_advice="Disable /actuator/heapdump exposure in production.",
                        discovered_by_agent=self.name,
                        reasoning_mode="heuristic",
                        verified_by_gate=False,
                    ))

            # Test 2d (Deep Mode): X-Forwarded-Host / Host Header Redirect Poisoning (CWE-644)
            if is_deep:
                evil_host = "vapt-host-check.invalid"
                host_res = await self._send_request(
                    client,
                    "GET",
                    base_url,
                    headers={"X-Forwarded-Host": evil_host},
                    timeout=profile["probe_timeout"],
                    follow_redirects=False,
                )
                if host_res is not None:
                    loc = host_res.headers.get("location", "")
                    if evil_host in loc.lower():
                        evidence = self.record_finding_evidence(
                            method="GET",
                            url=base_url,
                            status_code=host_res.status_code,
                            payload=f"X-Forwarded-Host: {evil_host}",
                            response_body=f"HTTP {host_res.status_code}\nLocation: {loc}",
                            headers={"X-Forwarded-Host": evil_host},
                            response_headers={"location": loc},
                        )
                        cvss = CVSSEngine.create_metrics(av="N", ac="H", pr="N", ui="R", s="C", c="L", i="L", a="N")
                        findings.append(VulnerabilityFinding(
                            finding_id=f"VULN-HOST-{len(findings)+1:03d}",
                            title="Host Header / X-Forwarded-Host Redirect Poisoning",
                            severity=cvss.severity,
                            category="HOST_HEADER_INJECTION",
                            owasp_top10="A05:2021-Security Misconfiguration",
                            cwe_id="CWE-644",
                            affected_url=base_url,
                            http_method="GET",
                            affected_parameter="X-Forwarded-Host",
                            cvss=cvss,
                            confidence=ConfidenceLevel.CERTAIN,
                            description=f"Server used untrusted X-Forwarded-Host '{evil_host}' directly in redirect Location: {loc}.",
                            plain_english_summary="An attacker can spoof the incoming host header to poison password-reset links or redirect URLs.",
                            where_is_the_flaw=f"Host/proxy header handling on '{base_url}'.",
                            how_attacker_exploits=f"1. Send GET with `X-Forwarded-Host: {evil_host}`.\n2. Confirm redirect Location reflects attacker host.",
                            real_world_impact="Password-reset poisoning and web cache poisoning.",
                            reproduction_steps=[f"GET {base_url} with X-Forwarded-Host: {evil_host}"],
                            kali_manual_verification=f"curl -s -I '{base_url}' -H 'X-Forwarded-Host: {evil_host}' | grep -i '^location:'",
                            evidence=evidence,
                            remediation_advice="Ignore untrusted X-Forwarded-Host headers and validate Host against a strict server-side allowlist.",
                            discovered_by_agent=self.name,
                            reasoning_mode="heuristic",
                            verified_by_gate=False,
                        ))

            # Test 3: Path Traversal / Arbitrary File Read + Stack Trace / Secret Leak Scan
            for ep in endpoints:
                if ep.surface_category == "STATIC":
                    continue
                endpoint_responded = False

                # Passive response scan for verbose stack traces / leaked keys on normal GET
                base_ep_res = await self._send_request(client, "GET", ep.url, timeout=3.0)
                if base_ep_res is not None:
                    endpoint_responded = True
                    for leak_label, leak_re in _STACK_OR_SECRET_PATTERNS:
                        if leak_re.search(base_ep_res.text):
                            evidence = self.record_finding_evidence(
                                method="GET",
                                url=ep.url,
                                status_code=base_ep_res.status_code,
                                payload="Passive Response Inspection",
                                response_body=base_ep_res.text,
                            )
                            cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="N", s="U", c="H" if "Key" in leak_label else "L", i="N", a="N")
                            findings.append(VulnerabilityFinding(
                                finding_id=f"VULN-LEAK-{len(findings)+1:03d}",
                                title=f"Sensitive Information Disclosure ({leak_label}) on {ep.url}",
                                severity=cvss.severity,
                                category="INFO_DISCLOSURE",
                                owasp_top10="A05:2021-Security Misconfiguration",
                                cwe_id="CWE-798" if "Key" in leak_label else "CWE-209",
                                affected_url=ep.url,
                                http_method="GET",
                                affected_parameter=None,
                                cvss=cvss,
                                confidence=ConfidenceLevel.CERTAIN,
                                description=f"Response body discloses {leak_label}.",
                                plain_english_summary="The application leaks internal debug stack traces or hardcoded secret keys directly in HTTP responses.",
                                where_is_the_flaw=f"Endpoint 'GET {ep.url}'.",
                                how_attacker_exploits=f"1. Request `{ep.url}`.\n2. Extract exposed {leak_label}.",
                                real_world_impact="Exposed secrets enable account/cloud takeover; stack traces reveal internal paths and frameworks.",
                                reproduction_steps=[f"GET {ep.url}", f"Observe {leak_label} in response"],
                                kali_manual_verification=f"curl -s -i '{ep.url}'",
                                evidence=evidence,
                                remediation_advice="Disable debug mode in production, return generic error responses, and rotate any exposed secrets.",
                                remediation_code_sample="DEBUG = False  # Return generic 500 error JSON without traceback",
                                discovered_by_agent=self.name,
                                reasoning_mode="heuristic",
                                verified_by_gate=False,
                            ))
                            break

                traversal_params = ep.parameters if ep.parameters else ["file", "path", "filename", "doc", "view", "page"]
                traversal_payloads = [
                    "../../../../etc/passwd",
                    "..%2f..%2f..%2f..%2fetc%2fpasswd",
                    "..\\..\\..\\..\\windows\\win.ini",
                ]
                if is_deep:
                    traversal_payloads.extend([
                        "....//....//....//etc/passwd",
                        "..%252f..%252f..%252fetc%252fpasswd",
                        "/etc/passwd",
                    ])

                for p in traversal_params[: profile["max_params"]]:
                    for payload in traversal_payloads:
                        probe_params = {p: payload}
                        res = await self._send_request(client, ep.method, ep.url, params=probe_params)
                        if res is not None:
                            endpoint_responded = True
                        if res is not None and res.status_code == 200:
                            if any(k in res.text.lower() for k in ["just a moment...", "challenges.cloudflare.com", "cf-chl-widget", "attention required! | cloudflare"]):
                                continue

                            is_passwd = "root:x:0:0:" in res.text
                            is_win_ini = ("[fonts]" in res.text.lower() or "[extensions]" in res.text.lower()) and "<!doctype html" not in res.text.lower()

                            if is_passwd or is_win_ini:
                                evidence = self.record_finding_evidence(
                                    method=ep.method,
                                    url=f"{ep.url}?{urlencode(probe_params)}",
                                    status_code=res.status_code,
                                    payload=payload,
                                    response_body=res.text,
                                )
                                cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="N", a="N")
                                findings.append(VulnerabilityFinding(
                                    finding_id=f"VULN-TRAV-{len(findings)+1:03d}",
                                    title=f"Path Traversal Arbitrary File Read in '{p}'",
                                    severity=cvss.severity,
                                    category="SENSITIVE_DATA_EXPOSURE",
                                    owasp_top10="A01:2021-Broken Access Control",
                                    cwe_id="CWE-22",
                                    affected_url=ep.url,
                                    http_method=ep.method,
                                    affected_parameter=p,
                                    cvss=cvss,
                                    confidence=ConfidenceLevel.CERTAIN,
                                    description="Arbitrary file system paths can be read due to insufficient validation of path traversal sequences.",
                                    plain_english_summary="The application accepts '../' path sequences and lets attackers escape the allowed folder to read host system files.",
                                    where_is_the_flaw=f"Endpoint '{ep.method} {ep.url}' parameter '{p}'.",
                                    how_attacker_exploits=f"1. Send `{p}={payload}`.\n2. Server reads and returns host file contents.",
                                    real_world_impact="Disclosure of OS files, credentials, and application secrets.",
                                    reproduction_steps=[f"Send {ep.method} {ep.url} with {p}={payload}"],
                                    kali_manual_verification=f"curl -s -i -X {ep.method} '{ep.url}?{urlencode(probe_params)}'",
                                    evidence=evidence,
                                    remediation_advice="Resolve canonical paths and verify containment within an allowed base directory.",
                                    remediation_code_sample="target = (safe_dir / user_input).resolve()\nif not target.is_relative_to(safe_dir): raise PermissionError()",
                                    discovered_by_agent=self.name,
                                    reasoning_mode="heuristic",
                                    verified_by_gate=False,
                                ))
                                ep.tested_vectors.append("PATH_TRAVERSAL")
                                break

                if endpoint_responded and self.name not in ep.tested_by_agents:
                    ep.tested_by_agents.append(self.name)

        return findings
