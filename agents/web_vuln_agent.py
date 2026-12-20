"""
Wave 3: Web Application Vulnerability Specialist Agent.
Autonomously probes endpoints for SQL Injection, XSS, SSRF, and Command Injection.
Captures cryptographic evidence for every verified vulnerability using concurrent async probes.
"""

import asyncio
import json
import random
from typing import List, Dict, Any, Optional
from urllib.parse import urlencode, urlparse
import httpx
from agents.base_agent import BaseAgent
from core.config import get_scan_profile
from core.schemas import ServiceEndpoint, VulnerabilityFinding, ConfidenceLevel, TargetScope
from core.evidence_vault import EvidenceVault
from core.llm_brain import AIBrain
from core.cvss_engine import CVSSEngine


class WebVulnAgent(BaseAgent):
    """Specialist agent targeting Web Application vulnerabilities (OWASP A03 / A07 / A10)."""

    def __init__(
        self,
        scope: TargetScope,
        vault: EvidenceVault,
        brain: AIBrain,
        transport: Optional[httpx.AsyncBaseTransport] = None
    ):
        super().__init__("WebVulnAgent", scope, vault, brain, transport=transport)
        self.profile = get_scan_profile(scope.safe_mode, scope.scan_mode)
        self.semaphore = asyncio.Semaphore(self.profile["semaphore_limit"])

    async def _test_sqli_probe(self, client: httpx.AsyncClient, ep: ServiceEndpoint, param: str, payload: str) -> Optional[VulnerabilityFinding]:
        async with self.semaphore:
            probe_params = {param: payload}
            use_json = ep.method in ("POST", "PUT", "PATCH") and (ep.content_type or "").lower().startswith("application/json")
            res = await self._send_request(
                client, ep.method, ep.url,
                params=probe_params if ep.method == "GET" else None,
                data=None if (ep.method == "GET" or use_json) else probe_params,
                json_body=probe_params if use_json else None,
                timeout=3.0
            )
            if res is not None:
                if self.name not in ep.tested_by_agents:
                    ep.tested_by_agents.append(self.name)
                # Prohibit false positives on WAF challenge / block pages
                if any(k in res.text.lower() for k in ["just a moment...", "challenges.cloudflare.com", "cf-chl-widget", "attention required! | cloudflare"]):
                    return None

                analysis = await self.brain.analyze_vulnerability_hypothesis_async(
                    ep.url, param, payload, res.status_code, res.text, "SQLI"
                )
                if analysis["is_vulnerable"]:
                    encoded_url = f"{ep.url}?{urlencode(probe_params)}" if ep.method == "GET" else ep.url
                    req_headers = (
                        {"Content-Type": "application/json"}
                        if use_json
                        else (None if ep.method == "GET" else {"Content-Type": "application/x-www-form-urlencoded"})
                    )
                    req_body = (
                        json.dumps(probe_params)
                        if use_json
                        else (None if ep.method == "GET" else urlencode(probe_params))
                    )
                    evidence = self.record_finding_evidence(
                        method=ep.method,
                        url=encoded_url,
                        status_code=res.status_code,
                        payload=payload,
                        response_body=res.text,
                        headers=req_headers,
                        request_body=req_body,
                    )
                    cvss = CVSSEngine.get_template_metrics("sqli")
                    return VulnerabilityFinding(
                        finding_id=f"VULN-SQLI-{abs(hash(ep.url + param)) % 1000:03d}",
                        title=f"SQL Injection in parameter '{param}'",
                        severity=cvss.severity,
                        category="INJECTION",
                        owasp_top10="A03:2021-Injection",
                        cwe_id="CWE-89",
                        affected_url=ep.url,
                        http_method=ep.method,
                        affected_parameter=param,
                        cvss=cvss,
                        confidence=ConfidenceLevel(analysis.get("confidence", "CERTAIN")),
                        description=f"Database engine error detected when injected with SQL metacharacters: {analysis['reasoning']}",
                        plain_english_summary="The website takes what you type in the search/input box and pastes it straight into the database query without checking it first. It's like asking a bank teller for your balance, but slipping in a fake note that commands the teller to hand over everyone's bank account numbers.",
                        where_is_the_flaw=f"Endpoint '{ep.method} {ep.url}' at parameter '{param}'. The backend uses string concatenation (e.g. query = 'SELECT ... ' + user_input) instead of parameterized queries.",
                        how_attacker_exploits="1. Attacker sends a single quote (') to break the query syntax.\n2. Injects an unconditional SQL command (e.g. ' OR 1=1 --).\n3. Uses UNION SELECT or automated tools to dump entire database tables (users, passwords, credit cards).",
                        real_world_impact="Mass Data Breach: Total unauthorized dump of customer passwords, confidential records, and potential remote control over the database server.",
                        reproduction_steps=[
                            f"Send {ep.method} request to {ep.url}",
                            f"Inject payload '{payload}' into parameter '{param}'",
                            "Observe database error disclosure or record bypass in the response"
                        ],
                        kali_manual_verification=f"""# Step 1: In Kali Linux Terminal, test injection with metacharacter probe:
curl -v -i -X {ep.method} '{ep.url}?{param}=1%27'

# Step 2: Observe response body for database engine error signatures:
# - SQLite: "sqlite3.OperationalError"
# - MySQL: "error in your SQL syntax"
# - PostgreSQL: "psycopg2.OperationalError" or "syntax error at or near"

# Step 3: Confirm with differential boolean queries:
curl -s -i -X {ep.method} '{ep.url}?{param}=1%27%20OR%201=1%20--' > /tmp/sqli_true.html
curl -s -i -X {ep.method} '{ep.url}?{param}=1%27%20AND%201=2%20--' > /tmp/sqli_false.html
diff -u /tmp/sqli_true.html /tmp/sqli_false.html""",
                        evidence=evidence,
                        remediation_advice="Adopt parameterized queries / prepared statements (e.g. SQLAlchemy, PDO, ORM bind variables) and strictly avoid dynamic string concatenation in SQL queries.",
                        remediation_code_sample="""# Secure Implementation (SQLAlchemy parameterized):
stmt = select(User).where(User.username == param_username)
result = await session.execute(stmt)""",
                        discovered_by_agent=self.name,
                        reasoning_mode=analysis.get("reasoning_mode", "heuristic"),
                        llm_provider=analysis.get("llm_provider"),
                        llm_model=analysis.get("llm_model"),
                        verified_by_gate=False
                    )
            return None

    async def _test_xss_probe(self, client: httpx.AsyncClient, ep: ServiceEndpoint, param: str, payload: str) -> Optional[VulnerabilityFinding]:
        async with self.semaphore:
            probe_params = {param: payload}
            res = await self._send_request(
                client, ep.method, ep.url,
                params=probe_params if ep.method == "GET" else None,
                data=probe_params if ep.method == "POST" else None,
                timeout=3.0
            )
            if res is not None:
                if self.name not in ep.tested_by_agents:
                    ep.tested_by_agents.append(self.name)
                # Prohibit XSS on WAF challenge / block pages
                if any(k in res.text.lower() for k in ["just a moment...", "challenges.cloudflare.com", "cf-chl-widget", "attention required! | cloudflare"]):
                    return None

                # Prohibit XSS on non-HTML responses (browsers do not execute scripts in application/json)
                c_type = res.headers.get("content-type", "").lower()
                if "application/json" in c_type or "application/pdf" in c_type or "image/" in c_type:
                    return None

                # Must be reflected raw and unescaped (if &lt;script&gt; is returned, it is safe and sanitized)
                if payload not in res.text:
                    return None

                analysis = await self.brain.analyze_vulnerability_hypothesis_async(
                    ep.url, param, payload, res.status_code, res.text, "XSS"
                )
                if analysis["is_vulnerable"]:
                    encoded_url = f"{ep.url}?{urlencode(probe_params)}" if ep.method == "GET" else ep.url
                    evidence = self.record_finding_evidence(
                        method=ep.method,
                        url=encoded_url,
                        status_code=res.status_code,
                        payload=payload,
                        response_body=res.text,
                        headers=None if ep.method == "GET" else {"Content-Type": "application/x-www-form-urlencoded"},
                        request_body=None if ep.method == "GET" else urlencode(probe_params),
                    )
                    cvss = CVSSEngine.get_template_metrics("xss")
                    return VulnerabilityFinding(
                        finding_id=f"VULN-XSS-{abs(hash(ep.url + param)) % 1000:03d}",
                        title=f"Reflected Cross-Site Scripting (XSS) in '{param}'",
                        severity=cvss.severity,
                        category="XSS",
                        owasp_top10="A03:2021-Injection",
                        cwe_id="CWE-79",
                        affected_url=ep.url,
                        http_method=ep.method,
                        affected_parameter=param,
                        cvss=cvss,
                        confidence=ConfidenceLevel(analysis.get("confidence", "CERTAIN")),
                        description="User-supplied payload is reflected directly into HTML output without contextual sanitization or entity encoding.",
                        plain_english_summary="The website takes what you type and echoes it straight onto the web page without filtering. This allows an attacker to inject hidden JavaScript code that runs inside another user's browser when they open a link.",
                        where_is_the_flaw=f"Endpoint '{ep.method} {ep.url}' at parameter '{param}'. The server template renders the parameter directly into HTML without escaping dangerous characters like <, >, or quotes.",
                        how_attacker_exploits="1. Attacker crafts a malicious URL containing a JavaScript payload.\n2. Sends the link to a victim (via email or chat).\n3. When the victim clicks, the script runs in their session, silently stealing their login cookies or redirecting them to a fake phishing portal.",
                        real_world_impact="Account Takeover: Session cookie theft, keystroke logging, and unauthorized actions taken under the victim's identity.",
                        reproduction_steps=[
                            f"Open target URL with '{param}' assigned payload",
                            "Verify raw script tag reflection inside browser document DOM"
                        ],
                        kali_manual_verification=f"""# Step 1: In Kali Linux Terminal, verify unescaped reflection:
curl -s -i -X {ep.method} '{ep.url}?{param}=%3Cscript%3Ealert(%27VAPT_XSS_PROBE%27)%3C/script%3E' | grep -i "<script>alert('VAPT_XSS_PROBE')</script>"

# Step 2: Open Chromium / Firefox in Kali Linux:
# Navigate directly to: {ep.url}?{param}=<script>alert(document.domain)</script>

# Step 3: Open Browser DevTools (F12 -> Elements tab):
# Verify that the script element is parsed directly as an active DOM node, not as encoded text (&lt;script&gt;).""",
                        evidence=evidence,
                        remediation_advice="Apply contextual HTML entity encoding (e.g., html.escape in Python, DOMPurify on frontend) and deploy a strict Content Security Policy (CSP).",
                        remediation_code_sample="""# Secure Implementation (HTML Escaping):
import html
safe_input = html.escape(user_input)""",
                        discovered_by_agent=self.name,
                        reasoning_mode=analysis.get("reasoning_mode", "heuristic"),
                        llm_provider=analysis.get("llm_provider"),
                        llm_model=analysis.get("llm_model"),
                        verified_by_gate=False
                    )
            return None

    async def _test_blind_boolean_sqli(self, client: httpx.AsyncClient, ep: ServiceEndpoint, param: str) -> Optional[VulnerabilityFinding]:
        """
        Real 4-request stability-checked boolean-differential blind SQLi probe:
          - Baseline (non-existent benign token) must match FALSE predicate response.
          - Two distinct TRUE predicates must match each other.
          - TRUE response must differ from FALSE response.
          - Pure reflection/echo of the payload string is rejected.
        """
        async with self.semaphore:
            base_val = "vapt_benign_probe_9917"
            true1_val = "1' AND '1'='1"
            true2_val = "1' AND '2'='2"
            false_val = "1' AND '1'='2"

            async def _fetch(val: str) -> Optional[httpx.Response]:
                p_dict = {param: val}
                return await self._send_request(
                    client,
                    ep.method,
                    ep.url,
                    params=p_dict if ep.method == "GET" else None,
                    data=p_dict if ep.method == "POST" else None,
                    timeout=3.0,
                )

            b_res, t1_res, t2_res, f_res = await asyncio.gather(
                _fetch(base_val), _fetch(true1_val), _fetch(true2_val), _fetch(false_val)
            )
            if not all(r is not None and r.status_code == 200 for r in (b_res, t1_res, t2_res, f_res)):
                return None

            if self.name not in ep.tested_by_agents:
                ep.tested_by_agents.append(self.name)

            # Reject WAF challenges or SPA catch-all shells
            combined_lower = (b_res.text + t1_res.text + f_res.text).lower()
            if any(k in combined_lower for k in [
                "just a moment...", "challenges.cloudflare.com", "cf-chl-widget",
                "create-react-app", '<div id="root"', '<div id="app"',
            ]):
                return None

            # Reject echo/search APIs that simply reflect input back
            if (
                base_val in b_res.text
                or true1_val in t1_res.text
                or "and '1'='1" in t1_res.text.lower()
                or "and '1'='2" in f_res.text.lower()
            ):
                return None

            b_txt = b_res.text.strip()
            t1_txt = t1_res.text.strip()
            t2_txt = t2_res.text.strip()
            f_txt = f_res.text.strip()

            baseline_matches_false = (b_txt == f_txt)
            true_matches_true2 = (t1_txt == t2_txt)
            true_differs_from_false = (t1_txt != f_txt)

            if not (baseline_matches_false and true_matches_true2 and true_differs_from_false):
                return None

            diff_proof = json.dumps({
                "blind_boolean_diff": True,
                "parameter": param,
                "baseline_value": base_val,
                "true_payload_1": true1_val,
                "true_payload_2": true2_val,
                "false_payload": false_val,
                "baseline_matches_false": True,
                "true_matches_true2": True,
                "true_differs_from_false": True,
                "baseline_sample": b_txt[:200],
                "true_sample": t1_txt[:200],
                "false_sample": f_txt[:200],
            })
            encoded_url = f"{ep.url}?{urlencode({param: true1_val})}" if ep.method == "GET" else ep.url
            evidence = self.record_finding_evidence(
                method=ep.method,
                url=encoded_url,
                status_code=t1_res.status_code,
                payload=f"TRUE: {true1_val} | FALSE: {false_val}",
                response_body=diff_proof,
                headers=None if ep.method == "GET" else {"Content-Type": "application/x-www-form-urlencoded"},
                request_body=None if ep.method == "GET" else urlencode({param: true1_val}),
            )
            cvss = CVSSEngine.get_template_metrics("sqli")
            return VulnerabilityFinding(
                finding_id=f"VULN-BSQLI-{abs(hash(ep.url + param)) % 1000:03d}",
                title=f"Boolean-Based Blind SQL Injection in parameter '{param}'",
                severity=cvss.severity,
                category="INJECTION",
                owasp_top10="A03:2021-Injection",
                cwe_id="CWE-89",
                affected_url=ep.url,
                http_method=ep.method,
                affected_parameter=param,
                cvss=cvss,
                confidence=ConfidenceLevel.FIRM,
                description="Boolean-differential SQL injection confirmed across 4 stability probes: two distinct TRUE predicates returned identical responses differing from both FALSE and benign baseline responses.",
                plain_english_summary="Even though the site hides database errors, it silently behaves differently when a true vs. false SQL condition is injected, letting an attacker extract database contents one bit at a time.",
                where_is_the_flaw=f"Endpoint '{ep.method} {ep.url}' at parameter '{param}'. User input alters SQL boolean evaluation.",
                how_attacker_exploits="1. Attacker sends TRUE (`1' AND '1'='1`) and FALSE (`1' AND '1'='2`) SQL predicates.\n2. Observes deterministic response differences.\n3. Uses binary search predicates (e.g., `SUBSTRING(password,1,1)='a'`) to extract data character-by-character.",
                real_world_impact="Data Exfiltration: Complete extraction of database contents despite suppressed error messages.",
                reproduction_steps=[
                    f"Send baseline request with {param}={base_val}",
                    f"Send TRUE request with {param}={true1_val} and confirm match with {param}={true2_val}",
                    f"Send FALSE request with {param}={false_val} and confirm match with baseline while differing from TRUE",
                ],
                kali_manual_verification=f"""# Compare TRUE vs FALSE boolean SQLi responses in Kali Linux:
curl -s '{ep.url}?{param}=1%27%20AND%20%271%27=%271' > /tmp/bsqli_true.txt
curl -s '{ep.url}?{param}=1%27%20AND%20%271%27=%272' > /tmp/bsqli_false.txt
diff -u /tmp/bsqli_true.txt /tmp/bsqli_false.txt""",
                evidence=evidence,
                remediation_advice="Use parameterized queries / prepared statements for all database access.",
                remediation_code_sample="stmt = select(Item).where(Item.name == user_input)",
                discovered_by_agent=self.name,
                reasoning_mode="heuristic",
                verified_by_gate=False,
            )

    async def _test_ssti_probe(self, client: httpx.AsyncClient, ep: ServiceEndpoint, param: str) -> Optional[VulnerabilityFinding]:
        """Server-Side Template Injection (CWE-94/CWE-1336) via random per-probe arithmetic."""
        async with self.semaphore:
            a = random.randint(1300, 4900)
            b = random.randint(1300, 4900)
            expected = str(a * b)
            expr = f"{a}*{b}"
            templates = [
                ("Jinja2/Twig", f"{{{{{expr}}}}}"),
                ("EL/Freemarker", f"${{{expr}}}"),
                ("ERB", f"<%= {expr} %>"),
            ]
            for engine_name, payload in templates:
                probe_params = {param: payload}
                res = await self._send_request(
                    client,
                    ep.method,
                    ep.url,
                    params=probe_params if ep.method == "GET" else None,
                    data=probe_params if ep.method == "POST" else None,
                    timeout=3.0,
                )
                if res is None or res.status_code != 200:
                    continue
                if self.name not in ep.tested_by_agents:
                    ep.tested_by_agents.append(self.name)
                lower = res.text.lower()
                if any(w in lower for w in ["just a moment...", "challenges.cloudflare.com", "cf-chl-widget"]):
                    continue
                # Must contain evaluated product WITHOUT echoing raw expression
                if expected in res.text and expr not in res.text and payload not in res.text:
                    encoded_url = f"{ep.url}?{urlencode(probe_params)}" if ep.method == "GET" else ep.url
                    evidence = self.record_finding_evidence(
                        method=ep.method,
                        url=encoded_url,
                        status_code=res.status_code,
                        payload=payload,
                        response_body=res.text,
                        headers=None if ep.method == "GET" else {"Content-Type": "application/x-www-form-urlencoded"},
                        request_body=None if ep.method == "GET" else urlencode(probe_params),
                    )
                    cvss = CVSSEngine.get_template_metrics("rce")
                    return VulnerabilityFinding(
                        finding_id=f"VULN-SSTI-{abs(hash(ep.url + param)) % 1000:03d}",
                        title=f"Server-Side Template Injection ({engine_name}) in '{param}'",
                        severity=cvss.severity,
                        category="SSTI",
                        owasp_top10="A03:2021-Injection",
                        cwe_id="CWE-94",
                        affected_url=ep.url,
                        http_method=ep.method,
                        affected_parameter=param,
                        cvss=cvss,
                        confidence=ConfidenceLevel.CERTAIN,
                        description=f"Template expression '{payload}' evaluated server-side to '{expected}' without literal echo.",
                        plain_english_summary="The server feeds user input directly into a template engine as executable code instead of plain text, allowing attackers to run arbitrary code on the server.",
                        where_is_the_flaw=f"Endpoint '{ep.method} {ep.url}' parameter '{param}'.",
                        how_attacker_exploits=f"1. Submit template probe `{payload}`.\n2. Confirm server evaluates expression to `{expected}`.\n3. Escalate to environment/file read or OS command execution.",
                        real_world_impact="Remote Code Execution (RCE) and full server compromise.",
                        reproduction_steps=[f"Send {ep.method} {encoded_url}", f"Verify '{expected}' appears without literal '{expr}'"],
                        kali_manual_verification=f"curl -s -i -X {ep.method} '{encoded_url}'",
                        evidence=evidence,
                        remediation_advice="Never pass untrusted input as a template string; render static templates with context variables and enable sandboxing.",
                        remediation_code_sample="return render_template('greeting.html', name=user_input)",
                        discovered_by_agent=self.name,
                        reasoning_mode="heuristic",
                        verified_by_gate=False,
                    )
            return None

    async def _test_command_injection_probe(self, client: httpx.AsyncClient, ep: ServiceEndpoint, param: str) -> Optional[VulnerabilityFinding]:
        """OS Command Injection (CWE-78) via dynamic per-probe arithmetic evaluation."""
        async with self.semaphore:
            a = random.randint(21000, 49000)
            b = random.randint(1100, 9900)
            expected = str(a + b)
            expr = f"{a}+{b}"
            payloads = [
                f"127.0.0.1;echo $(({expr}))",
                f"127.0.0.1|echo $(({expr}))",
                f"$(echo $(({expr})))",
            ]
            for payload in payloads:
                probe_params = {param: payload}
                res = await self._send_request(
                    client,
                    ep.method,
                    ep.url,
                    params=probe_params if ep.method == "GET" else None,
                    data=probe_params if ep.method == "POST" else None,
                    timeout=3.0,
                )
                if res is None or res.status_code != 200:
                    continue
                if self.name not in ep.tested_by_agents:
                    ep.tested_by_agents.append(self.name)
                lower = res.text.lower()
                if any(w in lower for w in ["just a moment...", "challenges.cloudflare.com", "cf-chl-widget"]):
                    continue
                if expected in res.text and expr not in res.text and "$((" not in res.text:
                    encoded_url = f"{ep.url}?{urlencode(probe_params)}" if ep.method == "GET" else ep.url
                    evidence = self.record_finding_evidence(
                        method=ep.method,
                        url=encoded_url,
                        status_code=res.status_code,
                        payload=payload,
                        response_body=res.text,
                        headers=None if ep.method == "GET" else {"Content-Type": "application/x-www-form-urlencoded"},
                        request_body=None if ep.method == "GET" else urlencode(probe_params),
                    )
                    cvss = CVSSEngine.get_template_metrics("rce")
                    return VulnerabilityFinding(
                        finding_id=f"VULN-CMDI-{abs(hash(ep.url + param)) % 1000:03d}",
                        title=f"OS Command Injection in parameter '{param}'",
                        severity=cvss.severity,
                        category="COMMAND_INJECTION",
                        owasp_top10="A03:2021-Injection",
                        cwe_id="CWE-78",
                        affected_url=ep.url,
                        http_method=ep.method,
                        affected_parameter=param,
                        cvss=cvss,
                        confidence=ConfidenceLevel.CERTAIN,
                        description=f"Shell arithmetic probe '{payload}' evaluated on the host to '{expected}' without literal echo.",
                        plain_english_summary="The server passes user input directly into an operating system shell command, letting attackers run arbitrary OS commands.",
                        where_is_the_flaw=f"Endpoint '{ep.method} {ep.url}' parameter '{param}'.",
                        how_attacker_exploits=f"1. Inject shell metacharacter payload `{payload}`.\n2. Confirm evaluated result `{expected}` returns in output.",
                        real_world_impact="Remote Code Execution (RCE), full host takeover, and internal network pivoting.",
                        reproduction_steps=[f"Send {ep.method} {encoded_url}", f"Verify '{expected}' appears without raw expression '{expr}'"],
                        kali_manual_verification=f"curl -s -i -X {ep.method} '{encoded_url}'",
                        evidence=evidence,
                        remediation_advice="Avoid shell=True / os.system; invoke executables with argument lists and strict allowlists.",
                        remediation_code_sample="subprocess.run(['ping', '-c', '1', validated_ip], shell=False, check=True)",
                        discovered_by_agent=self.name,
                        reasoning_mode="heuristic",
                        verified_by_gate=False,
                    )
            return None

    async def _test_open_redirect(self, client: httpx.AsyncClient, ep: ServiceEndpoint, param: str) -> Optional[VulnerabilityFinding]:
        """Open Redirect (CWE-601) verifying Location header host matches attacker test domain."""
        async with self.semaphore:
            redirect_host = "evil-redirect-check.example"
            payload = f"https://{redirect_host}/landing"
            probe_params = {param: payload}
            res = await self._send_request(
                client,
                "GET",
                ep.url,
                params=probe_params,
                timeout=3.0,
                follow_redirects=False,
            )
            if res is None:
                return None
            if self.name not in ep.tested_by_agents:
                ep.tested_by_agents.append(self.name)
            if res.status_code not in (301, 302, 303, 307, 308):
                return None
            location = res.headers.get("location", "")
            loc_host = (urlparse(location).hostname or "").lower()
            if loc_host != redirect_host:
                return None
            encoded_url = f"{ep.url}?{urlencode(probe_params)}"
            evidence = self.record_finding_evidence(
                method="GET",
                url=encoded_url,
                status_code=res.status_code,
                payload=payload,
                response_body=f"HTTP {res.status_code}\nLocation: {location}",
                response_headers={"location": location},
            )
            cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="R", s="C", c="L", i="L", a="N")
            return VulnerabilityFinding(
                finding_id=f"VULN-REDIR-{abs(hash(ep.url + param)) % 1000:03d}",
                title=f"Open Redirect in parameter '{param}'",
                severity=cvss.severity,
                category="OPEN_REDIRECT",
                owasp_top10="A01:2021-Broken Access Control",
                cwe_id="CWE-601",
                affected_url=ep.url,
                http_method="GET",
                affected_parameter=param,
                cvss=cvss,
                confidence=ConfidenceLevel.CERTAIN,
                description=f"Server redirected client directly to arbitrary external host via Location: {location}.",
                plain_english_summary="A trusted link on this site can be tweaked to silently bounce users to a fake phishing website.",
                where_is_the_flaw=f"Endpoint 'GET {ep.url}' parameter '{param}'.",
                how_attacker_exploits=f"1. Send victim to `{encoded_url}`.\n2. Server responds with HTTP {res.status_code} to `{location}`.",
                real_world_impact="Phishing, credential harvesting, and OAuth redirect_uri token theft.",
                reproduction_steps=[f"Request {encoded_url} without following redirects", f"Verify Location header host is '{redirect_host}'"],
                kali_manual_verification=f"curl -s -I '{encoded_url}' | grep -i '^location:'",
                evidence=evidence,
                remediation_advice="Restrict redirects to relative paths or an explicit allowlist of trusted hosts.",
                remediation_code_sample="if urlparse(next_url).netloc not in ALLOWED_HOSTS: return redirect('/')",
                discovered_by_agent=self.name,
                reasoning_mode="heuristic",
                verified_by_gate=False,
            )

    async def _test_graphql_introspection(self, client: httpx.AsyncClient, ep: ServiceEndpoint) -> Optional[VulnerabilityFinding]:
        """Checks whether GraphQL introspection is exposed publicly."""
        query = {"query": "{__schema{types{name}}}"}
        res = await self._send_request(client, "POST", ep.url, json_body=query, timeout=3.0)
        if res is None or res.status_code != 200:
            return None
        if self.name not in ep.tested_by_agents:
            ep.tested_by_agents.append(self.name)
        lower = res.text.lower()
        if '"__schema"' in lower and '"types"' in lower and "not allowed" not in lower:
            body_json = json.dumps(query)
            evidence = self.record_finding_evidence(
                method="POST",
                url=ep.url,
                status_code=res.status_code,
                payload=body_json,
                response_body=res.text,
                headers={"Content-Type": "application/json"},
                request_body=body_json,
            )
            cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="N", s="U", c="L", i="N", a="N")
            return VulnerabilityFinding(
                finding_id=f"VULN-GQL-{abs(hash(ep.url)) % 1000:03d}",
                title=f"GraphQL Introspection Enabled on {ep.url}",
                severity=cvss.severity,
                category="GRAPHQL",
                owasp_top10="A05:2021-Security Misconfiguration",
                cwe_id="CWE-200",
                affected_url=ep.url,
                http_method="POST",
                affected_parameter="query",
                cvss=cvss,
                confidence=ConfidenceLevel.CERTAIN,
                description="GraphQL __schema introspection is enabled, exposing the full API schema including mutations and internal types.",
                plain_english_summary="The API hands attackers a complete blueprint of every internal query and mutation it supports.",
                where_is_the_flaw=f"GraphQL endpoint 'POST {ep.url}'.",
                how_attacker_exploits="1. POST `{__schema{types{name}}}`.\n2. Enumerate undocumented mutations and sensitive object fields.",
                real_world_impact="Expanded attack surface and easier discovery of IDOR / privilege-escalation mutations.",
                reproduction_steps=[f"POST introspection query to {ep.url}", "Confirm '__schema.types' returned in JSON"],
                kali_manual_verification=f"curl -s -X POST '{ep.url}' -H 'Content-Type: application/json' -d '{body_json}'",
                evidence=evidence,
                remediation_advice="Disable introspection in production GraphQL environments and enforce query depth/cost limits.",
                remediation_code_sample="schema = strawberry.Schema(query=Query, extensions=[DisableIntrospection])",
                discovered_by_agent=self.name,
                reasoning_mode="heuristic",
                verified_by_gate=False,
            )
        return None

    async def _test_crlf_injection(self, client: httpx.AsyncClient, ep: ServiceEndpoint, param: str) -> Optional[VulnerabilityFinding]:
        """Deep-mode CRLF Injection (CWE-113): checks actual injected response header, not body echo."""
        async with self.semaphore:
            payload = "vapt%0d%0aX-VAPT-CRLF:vapt_crlf_verified"
            raw_url = f"{ep.url}?{param}={payload}"
            res = await self._send_request(client, "GET", raw_url, timeout=self.profile["probe_timeout"], follow_redirects=False)
            if res is None:
                return None
            if self.name not in ep.tested_by_agents:
                ep.tested_by_agents.append(self.name)
            injected_val = res.headers.get("x-vapt-crlf", "")
            if injected_val.strip().lower() == "vapt_crlf_verified":
                evidence = self.record_finding_evidence(
                    method="GET",
                    url=raw_url,
                    status_code=res.status_code,
                    payload=payload,
                    response_body=f"HTTP {res.status_code}\nX-VAPT-CRLF: {injected_val}",
                    response_headers={"x-vapt-crlf": injected_val},
                )
                cvss = CVSSEngine.create_metrics(av="N", ac="L", pr="N", ui="R", s="C", c="L", i="L", a="N")
                return VulnerabilityFinding(
                    finding_id=f"VULN-CRLF-{abs(hash(ep.url + param)) % 1000:03d}",
                    title=f"CRLF Injection / HTTP Response Splitting in '{param}'",
                    severity=cvss.severity,
                    category="CRLF_INJECTION",
                    owasp_top10="A03:2021-Injection",
                    cwe_id="CWE-113",
                    affected_url=ep.url,
                    http_method="GET",
                    affected_parameter=param,
                    cvss=cvss,
                    confidence=ConfidenceLevel.CERTAIN,
                    description=f"CRLF sequence injected an arbitrary HTTP response header 'X-VAPT-CRLF: {injected_val}'.",
                    plain_english_summary="User input can inject raw line breaks into HTTP headers, letting attackers plant fake cookies or poison caches.",
                    where_is_the_flaw=f"Endpoint 'GET {ep.url}' parameter '{param}'.",
                    how_attacker_exploits=f"1. Send `{raw_url}`.\n2. Confirm `X-VAPT-CRLF: {injected_val}` appears as an HTTP response header.",
                    real_world_impact="Session fixation, cache poisoning, and header-based XSS.",
                    reproduction_steps=[f"Request {raw_url} without following redirects", "Inspect response headers for X-VAPT-CRLF"],
                    kali_manual_verification=f"curl -s -i '{raw_url}' | grep -i '^x-vapt-crlf:'",
                    evidence=evidence,
                    remediation_advice="Reject or strip CR (\\r) and LF (\\n) characters before placing input in HTTP headers.",
                    remediation_code_sample="safe_val = user_val.replace('\\r', '').replace('\\n', '')",
                    discovered_by_agent=self.name,
                    reasoning_mode="heuristic",
                    verified_by_gate=False,
                )
            return None

    async def execute(self, endpoints: List[ServiceEndpoint]) -> List[VulnerabilityFinding]:
        findings: List[VulnerabilityFinding] = []
        tasks = []
        is_deep = not self.scope.safe_mode
        max_params = self.profile["max_params"]
        timeout = self.profile["probe_timeout"]

        redirect_param_names = {
            "redirect", "redirect_url", "redirect_uri", "next", "url", "return",
            "return_to", "returnurl", "dest", "destination", "goto", "continue", "target", "callback",
        }

        sqli_payloads = ["' OR '1'='1", "admin' --", "1' UNION SELECT 1, 'vapt_sqli_probe_extract', 3 --"]
        xss_payloads = ["<script>alert('VAPT_XSS_PROBE')</script>", "\"><img src=x onerror=alert(1)>"]
        ssrf_payloads = ["http://169.254.169.254/latest/meta-data/"]
        if is_deep:
            sqli_payloads.extend([
                '1" OR "1"="1',
                "1) OR (1=1",
                'admin") --',
                "1 OR 1=1",
                "1' UNION SELECT 1, 'vapt_sqli_probe_extract', 3, 4 --",
            ])
            xss_payloads.extend([
                "'><script>alert('VAPT_XSS_PROBE')</script>",
                "<svg/onload=alert('VAPT_XSS_PROBE')>",
                "' onfocus=alert('VAPT_XSS_PROBE') autofocus='",
            ])
            ssrf_payloads.extend([
                "http://metadata.google.internal/computeMetadata/v1/project/project-id",
                "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
                "http://169.254.169.254/metadata/v1/",
                "http://[::1]/",
                "http://2130706433/",
            ])

        async with self.get_client(timeout=timeout) as client:
            for ep in endpoints:
                if ep.surface_category == "STATIC":
                    continue

                if "graphql" in ep.url.lower():
                    tasks.append(self._test_graphql_introspection(client, ep))

                params_to_test = ep.parameters if ep.parameters else ["id", "q", "query", "user", "name"]

                for p in params_to_test[:max_params]:
                    for payload in sqli_payloads:
                        tasks.append(self._test_sqli_probe(client, ep, p, payload))
                    tasks.append(self._test_blind_boolean_sqli(client, ep, p))

                for p in params_to_test[:max_params]:
                    for payload in xss_payloads:
                        tasks.append(self._test_xss_probe(client, ep, p, payload))

                # High-signal SSTI & OS Command Injection checks (wider in deep mode)
                for p in params_to_test[: (max_params if is_deep else 6)]:
                    pl = p.lower()
                    if is_deep or (
                        (ep.parameters or any(k in ep.url.lower() for k in ["render", "template", "preview", "echo", "greet"]))
                        and pl in {"name", "template", "tpl", "msg", "message", "text", "content", "q", "render"}
                    ):
                        tasks.append(self._test_ssti_probe(client, ep, p))
                    if is_deep or (
                        (ep.parameters or any(k in ep.url.lower() for k in ["ping", "exec", "cmd", "host", "lookup", "dig", "nslookup", "run"]))
                        and pl in {"host", "ip", "cmd", "command", "domain", "target", "q"}
                    ):
                        tasks.append(self._test_command_injection_probe(client, ep, p))

                # Open Redirect & deep CRLF checks
                for p in params_to_test[:max_params]:
                    if p.lower() in redirect_param_names or "redirect" in ep.url.lower():
                        tasks.append(self._test_open_redirect(client, ep, p))
                        if is_deep:
                            tasks.append(self._test_crlf_injection(client, ep, p))

                # Deep-mode HTTP header SQLi error checks
                if is_deep:
                    for hdr_name in ("User-Agent", "Referer", "X-Forwarded-For"):
                        hdr_res = await self._send_request(
                            client, ep.method, ep.url, headers={hdr_name: "' OR '1'='1"}, timeout=timeout
                        )
                        if hdr_res is not None:
                            hdr_analysis = await self.brain.analyze_vulnerability_hypothesis_async(
                                ep.url, hdr_name, "' OR '1'='1", hdr_res.status_code, hdr_res.text, "SQLI"
                            )
                            if hdr_analysis["is_vulnerable"]:
                                evidence = self.record_finding_evidence(
                                    method=ep.method,
                                    url=ep.url,
                                    status_code=hdr_res.status_code,
                                    payload=f"{hdr_name}: ' OR '1'='1",
                                    response_body=hdr_res.text,
                                    headers={hdr_name: "' OR '1'='1"},
                                )
                                cvss = CVSSEngine.get_template_metrics("sqli")
                                findings.append(VulnerabilityFinding(
                                    finding_id=f"VULN-HSQLI-{abs(hash(ep.url + hdr_name)) % 1000:03d}",
                                    title=f"SQL Injection via HTTP Header '{hdr_name}'",
                                    severity=cvss.severity,
                                    category="INJECTION",
                                    owasp_top10="A03:2021-Injection",
                                    cwe_id="CWE-89",
                                    affected_url=ep.url,
                                    http_method=ep.method,
                                    affected_parameter=f"Header:{hdr_name}",
                                    cvss=cvss,
                                    confidence=ConfidenceLevel(hdr_analysis.get("confidence", "CERTAIN")),
                                    description=f"Database error triggered via SQL metacharacter in HTTP header '{hdr_name}'.",
                                    plain_english_summary="The application inserts an HTTP header straight into a database query without sanitization.",
                                    where_is_the_flaw=f"Endpoint '{ep.method} {ep.url}' reading HTTP header '{hdr_name}'.",
                                    how_attacker_exploits=f"1. Send request with `{hdr_name}: ' OR '1'='1`.\n2. Observe database error.",
                                    real_world_impact="Mass data breach via second-order/header SQL injection.",
                                    reproduction_steps=[f"Send {ep.method} {ep.url} with header {hdr_name}: ' OR '1'='1"],
                                    kali_manual_verification=f"curl -s -i -X {ep.method} '{ep.url}' -H \"{hdr_name}: ' OR '1'='1\"",
                                    evidence=evidence,
                                    remediation_advice="Use parameterized queries for logged/processed HTTP headers.",
                                    discovered_by_agent=self.name,
                                    reasoning_mode=hdr_analysis.get("reasoning_mode", "heuristic"),
                                    llm_provider=hdr_analysis.get("llm_provider"),
                                    llm_model=hdr_analysis.get("llm_model"),
                                    verified_by_gate=False,
                                ))

                # SSRF check (single AWS probe in safe mode; multi-cloud + loopback variants in deep mode)
                if any(k in ep.url.lower() for k in ["fetch", "proxy", "image", "load"]) or "url" in ep.parameters or (is_deep and "target" in ep.parameters):
                    for ssrf_payload in ssrf_payloads:
                        probe_params = {"url": ssrf_payload}
                        res = await self._send_request(client, ep.method, ep.url, params=probe_params, timeout=timeout)
                        if res is None:
                            continue
                        if self.name not in ep.tested_by_agents:
                            ep.tested_by_agents.append(self.name)
                        if any(k in res.text.lower() for k in ["just a moment...", "challenges.cloudflare.com", "cf-chl-widget", "attention required! | cloudflare"]):
                            continue
                        if any(k in res.text.lower() for k in ["create-react-app", '<div id="root"', '<div id="app"', 'content="web site created']):
                            continue

                        analysis = await self.brain.analyze_vulnerability_hypothesis_async(
                            ep.url, "url", ssrf_payload, res.status_code, res.text, "SSRF"
                        )
                        if analysis["is_vulnerable"]:
                            evidence = self.record_finding_evidence(
                                method=ep.method,
                                url=f"{ep.url}?{urlencode(probe_params)}",
                                status_code=res.status_code,
                                payload=ssrf_payload,
                                response_body=res.text
                            )
                            cvss = CVSSEngine.get_template_metrics("ssrf")
                            findings.append(VulnerabilityFinding(
                                finding_id=f"VULN-SSRF-{len(findings)+1:03d}",
                                title="Server-Side Request Forgery (SSRF) to Cloud Metadata",
                                severity=cvss.severity,
                                category="SSRF",
                                owasp_top10="A10:2021-Server-Side Request Forgery",
                                cwe_id="CWE-918",
                                affected_url=ep.url,
                                http_method=ep.method,
                                affected_parameter="url",
                                cvss=cvss,
                                confidence=ConfidenceLevel(analysis.get("confidence", "CERTAIN")),
                                description="The server accepts arbitrary external URLs and queries them from within the trusted backend network boundary.",
                                plain_english_summary="The web server acts as an obedient proxy for the attacker. If the attacker tells it to fetch an address, it will fetch it—even if that address is a secret internal cloud management server that normal internet users can't reach.",
                                where_is_the_flaw=f"Endpoint '{ep.method} {ep.url}' at parameter 'url'. The server makes HTTP requests to user-supplied web addresses without restricting internal private IP spaces.",
                                how_attacker_exploits="1. Attacker sets the 'url' parameter to 'http://169.254.169.254/latest/meta-data/'.\n2. The server queries the internal AWS/GCP instance metadata endpoint on behalf of the attacker.\n3. The response contains temporary IAM admin credentials, secret keys, and internal network IP lists.",
                                real_world_impact="Cloud Infrastructure Takeover: Exposure of cloud IAM keys, unauthorized access to private databases, and lateral movement across the entire virtual network.",
                                reproduction_steps=[
                                    f"Request endpoint specifying cloud metadata destination ({ssrf_payload})",
                                    "Inspect response containing cloud IAM or instance credentials"
                                ],
                                kali_manual_verification=f"""# Step 1: In Kali Linux Terminal, probe cloud instance metadata endpoint:
curl -v -s -i -X {ep.method} '{ep.url}?{urlencode(probe_params)}'""",
                                evidence=evidence,
                                remediation_advice="Implement strict URL allowlisting, block private IP address spaces, and enforce IMDSv2 token authentication.",
                                remediation_code_sample="""# Secure Implementation (IP Range Validation):
import ipaddress
ip = ipaddress.ip_address(resolved_ip)
if ip.is_private or ip.is_loopback:
    raise SecurityException("Internal IP access denied")""",
                                discovered_by_agent=self.name,
                                reasoning_mode=analysis.get("reasoning_mode", "heuristic"),
                                llm_provider=analysis.get("llm_provider"),
                                llm_model=analysis.get("llm_model"),
                                verified_by_gate=False
                            ))
                            ep.tested_vectors.append("SSRF")
                            break

            # Run all probe tasks concurrently
            probe_results = await asyncio.gather(*tasks, return_exceptions=True)
            for res in probe_results:
                if isinstance(res, VulnerabilityFinding):
                    findings.append(res)

        return findings
