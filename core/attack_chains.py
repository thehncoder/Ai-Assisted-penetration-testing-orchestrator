"""
Defensive Attack-Chain & Composite Risk Correlation Engine (Intensive 3rd Mode).
Links individually verified findings into high-signal multi-finding risk chains
to help engineers prioritize the single defensive control that breaks the entire chain.
Pure analytical correlation — generates zero exploit scripts or weaponized payloads.
"""

from typing import Any, Dict, List, Set
from core.schemas import VulnerabilityFinding


_CHAIN_DEFINITIONS = [
    {
        "chain_id": "CHAIN-AI-EXEC",
        "title": "Prompt Injection + Autonomous Tool Abuse Risk Chain",
        "severity": "CRITICAL",
        "required_cwes": [{"CWE-77"}, {"CWE-285"}],
        "summary": "Untrusted prompts can override model instructions while an autonomous tool endpoint accepts privileged commands without an allowlist or approval gate.",
        "defensive_breakpoint": "Add strict tool allowlisting and human-in-the-loop approval before tool execution, plus input/output prompt guardrails.",
    },
    {
        "chain_id": "CHAIN-OIDC-REDIR",
        "title": "Open Redirect + Insecure OIDC Discovery Risk Chain",
        "severity": "CRITICAL",
        "required_cwes": [{"CWE-601"}, {"CWE-347"}],
        "summary": "An open redirect combined with weak OIDC signing/transport settings increases the risk of authorization-code or ID-token hijacking.",
        "defensive_breakpoint": "Enforce exact redirect_uri allowlists, disable 'alg: none', and mandate HTTPS on all OIDC endpoints.",
    },
    {
        "chain_id": "CHAIN-CORS-COOKIE",
        "title": "Permissive CORS + Weak Cookie Attributes Risk Chain",
        "severity": "HIGH",
        "required_cwes": [{"CWE-942"}, {"CWE-614"}],
        "summary": "Overly permissive CORS origin reflection paired with cookies lacking HttpOnly/SameSite increases cross-origin authenticated data-read and CSRF exposure.",
        "defensive_breakpoint": "Restrict CORS to an explicit origin allowlist and set HttpOnly, Secure, and SameSite=Lax/Strict on session cookies.",
    },
    {
        "chain_id": "CHAIN-MAP-ACCESS",
        "title": "Source-Map Disclosure + Broken Access Control Risk Chain",
        "severity": "HIGH",
        "required_cwes": [{"CWE-540"}, {"CWE-639", "CWE-306", "CWE-650", "CWE-863"}],
        "summary": "Public JavaScript source maps reveal internal routes and parameter schemas alongside endpoints missing proper authorization checks.",
        "defensive_breakpoint": "Remove .js.map files from production and enforce centralized server-side RBAC/ownership checks on every endpoint.",
    },
    {
        "chain_id": "CHAIN-CACHE-PII",
        "title": "Missing Cache-Control + Unauthorized Data Exposure Risk Chain",
        "severity": "HIGH",
        "required_cwes": [{"CWE-524"}, {"CWE-639", "CWE-306"}],
        "summary": "Sensitive PII or credential responses lack 'Cache-Control: no-store' and are reachable without strict object/function authorization.",
        "defensive_breakpoint": "Enforce authorization middleware and return 'Cache-Control: no-store' on all sensitive API responses.",
    },
    {
        "chain_id": "CHAIN-RECON-SECRET",
        "title": "Config/Secret Exposure + Verbose Error/Version Leak Risk Chain",
        "severity": "HIGH",
        "required_cwes": [{"CWE-538", "CWE-527", "CWE-530", "CWE-215"}, {"CWE-200", "CWE-209", "CWE-798"}],
        "summary": "Exposed environment/repository/backup files combined with stack traces or exact version banners dramatically lower attacker reconnaissance effort.",
        "defensive_breakpoint": "Block public dotfile/backup/actuator access, rotate exposed secrets, and disable debug stack traces and version banners.",
    },
    {
        "chain_id": "CHAIN-XSS-COOKIE",
        "title": "Reflected XSS + Missing HttpOnly Cookie Risk Chain",
        "severity": "HIGH",
        "required_cwes": [{"CWE-79"}, {"CWE-614"}],
        "summary": "Unencoded HTML reflection paired with cookies missing HttpOnly elevates XSS impact to direct browser session-cookie exposure.",
        "defensive_breakpoint": "Apply contextual HTML entity encoding, deploy a strict CSP, and mark all session cookies HttpOnly.",
    },
]


def correlate_attack_chains(findings: List[VulnerabilityFinding]) -> List[Dict[str, Any]]:
    """Identifies composite risk chains from individually verified findings."""
    cwe_to_findings: Dict[str, List[VulnerabilityFinding]] = {}
    for f in findings:
        cwe_to_findings.setdefault(f.cwe_id, []).append(f)

    chains: List[Dict[str, Any]] = []
    for defn in _CHAIN_DEFINITIONS:
        matched_findings: List[VulnerabilityFinding] = []
        matched_all = True
        seen_ids: Set[str] = set()
        for cwe_group in defn["required_cwes"]:
            group_hits = []
            for cwe in cwe_group:
                group_hits.extend(cwe_to_findings.get(cwe, []))
            if not group_hits:
                matched_all = False
                break
            for hit in group_hits:
                if hit.finding_id not in seen_ids:
                    seen_ids.add(hit.finding_id)
                    matched_findings.append(hit)
        if matched_all:
            chains.append({
                "chain_id": defn["chain_id"],
                "title": defn["title"],
                "severity": defn["severity"],
                "summary": defn["summary"],
                "defensive_breakpoint": defn["defensive_breakpoint"],
                "linked_findings": [
                    {"finding_id": f.finding_id, "title": f.title, "cwe_id": f.cwe_id, "affected_url": f.affected_url}
                    for f in matched_findings
                ],
            })
    return chains
