"""
Sensitive-Data Redaction Engine for outbound LLM triage requests.

Redacts credentials, tokens, private keys, cookies, API keys, and common PII
before sending HTTP probe URLs, payloads, or response snippets to external/cloud
LLM providers. Never modifies local EvidenceVault artifacts.
"""

import re
from typing import Dict, List, Tuple

_REDACTION_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    # Private key blocks
    (
        "private_key_block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED:PRIVATE_KEY]",
    ),
    # Authorization / Cookie headers
    (
        "bearer_token",
        re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*"),
        r"\1 [REDACTED:BEARER_TOKEN]",
    ),
    (
        "basic_auth",
        re.compile(r"(?i)\b(Basic)\s+[A-Za-z0-9+/=]{8,}"),
        r"\1 [REDACTED:BASIC_AUTH]",
    ),
    (
        "cookie_header",
        re.compile(r"(?im)^(cookie|set-cookie)\s*:\s*[^\r\n]+"),
        r"\1: [REDACTED:COOKIE]",
    ),
    # JWT tokens (three base64url segments starting with eyJ)
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"),
        "[REDACTED:JWT]",
    ),
    # Known cloud / SaaS API keys
    (
        "cloud_api_key",
        re.compile(
            r"\b("
            r"sk-ant-[A-Za-z0-9\-_]{10,}"
            r"|sk-proj-[A-Za-z0-9\-_]{10,}"
            r"|sk-[A-Za-z0-9\-_]{16,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|ASIA[0-9A-Z]{16}"
            r"|AIza[0-9A-Za-z\-_]{20,}"
            r"|gh[pousr]_[A-Za-z0-9_]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
            r"|sk_live_[A-Za-z0-9]{16,}"
            r"|pk_live_[A-Za-z0-9]{16,}"
            r")\b"
        ),
        "[REDACTED:API_KEY]",
    ),
    # Key=Value / JSON secret fields (keeps key name so LLM retains structural context!)
    (
        "json_secret_field",
        re.compile(
            r'(?i)("(?:password|passwd|pwd|secret|secret_key|jwt_signing_key|api_key|api_secret|'
            r'access_token|refresh_token|id_token|client_secret|private_key|db_password|auth_token|'
            r'session_id|sessionid|master_key)"\s*:\s*")([^"]*)(")'
        ),
        r"\1[REDACTED:SECRET]\3",
    ),
    (
        "kv_secret",
        re.compile(
            r"(?i)\b(password|passwd|secret_key|jwt_signing_key|api_key|access_token|refresh_token|"
            r"client_secret|db_password|auth_token)\s*=\s*([^\s&;'\",}]+)"
        ),
        r"\1=[REDACTED:SECRET]",
    ),
    # PII: SSN, Email, Credit Card-like numbers
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED:SSN]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    (
        "credit_card",
        re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
        "[REDACTED:CARD]",
    ),
]


def redact_sensitive_text(text: str) -> Tuple[str, Dict[str, int]]:
    """
    Redacts secrets, credentials, tokens, and PII from text before outbound LLM transmission.
    Returns (redacted_text, counts_by_category).
    """
    if not text:
        return text, {}

    redacted = text
    counts: Dict[str, int] = {}
    for label, pattern, replacement in _REDACTION_PATTERNS:
        redacted, n = pattern.subn(replacement, redacted)
        if n > 0:
            counts[label] = counts.get(label, 0) + n
    return redacted, counts
