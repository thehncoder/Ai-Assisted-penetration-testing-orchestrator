"""
Unit tests verifying sensitive-data redaction before outbound cloud LLM requests.
"""

import json
import httpx
import pytest

from core.llm_brain import AIBrain
from core.redaction import redact_sensitive_text


def test_redact_sensitive_text_masks_secrets_and_pii():
    raw = (
        "Authorization: Bearer super_secret_token_12345\n"
        "Cookie: sessionid=abc123xyz\n"
        '{"api_key": "sk-proj-1234567890abcdefghijklmnop", "email": "alice@example.com", '
        '"ssn": "123-45-6789", "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123"}\n'
        "AWS=AKIAIOSFODNN7EXAMPLE\n"
        "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----"
    )
    redacted, counts = redact_sensitive_text(raw)

    assert "super_secret_token_12345" not in redacted
    assert "abc123xyz" not in redacted
    assert "sk-proj-1234567890abcdefghijklmnop" not in redacted
    assert "alice@example.com" not in redacted
    assert "123-45-6789" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "MIIEvgIBADANBgkqhkiG9w0BAQ==" not in redacted
    assert "[REDACTED:BEARER_TOKEN]" in redacted
    assert "[REDACTED:COOKIE]" in redacted
    assert "[REDACTED:PRIVATE_KEY]" in redacted
    assert "[REDACTED:EMAIL]" in redacted
    assert "[REDACTED:SSN]" in redacted
    assert sum(counts.values()) >= 6


@pytest.mark.anyio
async def test_llm_brain_redacts_before_sending_to_cloud_endpoint():
    captured_body = {}

    async def handler(request: httpx.Request):
        captured_body["raw"] = request.read().decode("utf-8")
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({
                                "is_vulnerable": True,
                                "confidence": "CERTAIN",
                                "reasoning": "IDOR leaked PII.",
                                "cwe_id": "CWE-639",
                            })
                        }
                    }
                ]
            },
        )

    brain = AIBrain(
        provider="openai",
        api_key="sk-real-client-key",
        base_url="https://mock-cloud.local/v1",
        transport=httpx.MockTransport(handler),
        redact_before_llm=True,
    )
    res = await brain.analyze_vulnerability_hypothesis_async(
        endpoint_url="http://victim.local/api/profile?api_key=TOPSECRET999",
        param="id",
        payload="Bearer victim_bearer_xyz",
        status_code=200,
        response_body='{"email": "victim@corp.com", "secret_key": "ULTRA_SECRET", "ssn": "987-65-4321"}',
        category="IDOR",
    )
    assert "TOPSECRET999" not in captured_body["raw"]
    assert "victim_bearer_xyz" not in captured_body["raw"]
    assert "victim@corp.com" not in captured_body["raw"]
    assert "ULTRA_SECRET" not in captured_body["raw"]
    assert "987-65-4321" not in captured_body["raw"]
    assert res["llm_redacted"] is True
    assert brain.stats["redactions_applied"] >= 4
