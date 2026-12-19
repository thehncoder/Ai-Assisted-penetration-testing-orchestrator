"""
Tests for pluggable LLM integration in AIBrain.
Uses httpx.MockTransport to test real HTTP serialization, response parsing,
guardrail overrides, and explicit fallback honesty across OpenAI, Anthropic, and Gemini.
"""

import json
import httpx
import pytest

from core.llm_brain import AIBrain


@pytest.mark.anyio
async def test_heuristic_mode_explicitly_labeled():
    brain = AIBrain(provider="heuristic")
    assert brain.is_llm_configured() is False
    res = await brain.analyze_vulnerability_hypothesis_async(
        endpoint_url="http://target.local/api/search",
        param="q",
        payload="' OR 1=1 --",
        status_code=500,
        response_body="sqlite3.OperationalError: syntax error",
        category="SQLI",
    )
    assert res["is_vulnerable"] is True
    assert res["reasoning_mode"] == "heuristic"
    assert res["llm_provider"] is None
    assert brain.get_status_summary()["active_mode"] == "heuristic"


@pytest.mark.anyio
async def test_openai_compatible_llm_invocation_and_parsing():
    captured = {}

    async def handler(request: httpx.Request):
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.read().decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({
                                "is_vulnerable": True,
                                "confidence": "FIRM",
                                "reasoning": "SQLite operational error directly leaked after single-quote probe.",
                                "cwe_id": "CWE-89",
                            })
                        }
                    }
                ]
            },
        )

    brain = AIBrain(
        provider="openai",
        api_key="sk-test-key",
        model="gpt-4o-mini",
        base_url="https://mock-openai.local/v1",
        transport=httpx.MockTransport(handler),
    )
    assert brain.is_llm_configured() is True

    res = await brain.analyze_vulnerability_hypothesis_async(
        endpoint_url="http://target.local/api/search",
        param="q",
        payload="'",
        status_code=500,
        response_body="sqlite3.OperationalError: near syntax error",
        category="SQLI",
    )
    assert captured["url"] == "https://mock-openai.local/v1/chat/completions"
    assert captured["auth"] == "Bearer sk-test-key"
    assert captured["body"]["model"] == "gpt-4o-mini"
    assert res["is_vulnerable"] is True
    assert res["confidence"] == "FIRM"
    assert res["reasoning_mode"] == "llm"
    assert res["llm_provider"] == "openai"
    assert res["llm_overridden"] is False
    assert brain.get_status_summary()["active_mode"] == "llm"


@pytest.mark.anyio
async def test_anthropic_and_gemini_providers():
    async def anthropic_handler(request: httpx.Request):
        assert request.url.path == "/v1/messages"
        assert request.headers.get("x-api-key") == "ant-key"
        assert request.headers.get("anthropic-version") == "2023-06-01"
        return httpx.Response(
            200,
            json={
                "content": [
                    {
                        "type": "text",
                        "text": '```json\n{"is_vulnerable": false, "confidence": "TENTATIVE", "reasoning": "No SQL error observed.", "cwe_id": "CWE-200"}\n```',
                    }
                ]
            },
        )

    ant_brain = AIBrain(
        provider="anthropic",
        api_key="ant-key",
        base_url="https://mock-anthropic.local",
        transport=httpx.MockTransport(anthropic_handler),
    )
    ant_res = await ant_brain.analyze_vulnerability_hypothesis_async(
        "http://target.local/s", "q", "'", 200, "{'items': []}", "SQLI"
    )
    assert ant_res["reasoning_mode"] == "llm"
    assert ant_res["is_vulnerable"] is False

    async def gemini_handler(request: httpx.Request):
        assert ":generateContent" in request.url.path
        assert request.headers.get("x-goog-api-key") == "gem-key"
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps({
                                        "is_vulnerable": True,
                                        "confidence": "CERTAIN",
                                        "reasoning": "AWS metadata leaked.",
                                        "cwe_id": "CWE-918",
                                    })
                                }
                            ]
                        }
                    }
                ]
            },
        )

    gem_brain = AIBrain(
        provider="gemini",
        api_key="gem-key",
        base_url="https://mock-gemini.local",
        transport=httpx.MockTransport(gemini_handler),
    )
    gem_res = await gem_brain.analyze_vulnerability_hypothesis_async(
        "http://target.local/fetch", "url", "http://169.254.169.254/", 200, "ami-id: ami-123", "SSRF"
    )
    assert gem_res["reasoning_mode"] == "llm"
    assert gem_res["is_vulnerable"] is True
    assert gem_res["cwe_id"] == "CWE-918"


@pytest.mark.anyio
async def test_guardrail_overrides_hallucinated_llm_positive_on_waf():
    async def hallucinating_handler(request: httpx.Request):
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps({
                                "is_vulnerable": True,
                                "confidence": "CERTAIN",
                                "reasoning": "Looks vulnerable to me!",
                                "cwe_id": "CWE-89",
                            })
                        }
                    }
                ]
            },
        )

    brain = AIBrain(
        provider="openai",
        api_key="sk-test",
        base_url="https://mock-openai.local/v1",
        transport=httpx.MockTransport(hallucinating_handler),
    )
    res = await brain.analyze_vulnerability_hypothesis_async(
        endpoint_url="http://target.local/search",
        param="q",
        payload="' UNION SELECT 1--",
        status_code=403,
        response_body="<html><title>Just a moment...</title><script src='https://challenges.cloudflare.com'></script></html>",
        category="SQLI",
    )
    assert res["is_vulnerable"] is False
    assert res["llm_overridden"] is True
    assert brain.stats["llm_overrides"] == 1


@pytest.mark.anyio
async def test_llm_failure_explicitly_falls_back_to_heuristic():
    async def failing_handler(request: httpx.Request):
        return httpx.Response(503, text="Upstream model unavailable")

    brain = AIBrain(
        provider="openai",
        api_key="sk-test",
        base_url="https://mock-openai.local/v1",
        transport=httpx.MockTransport(failing_handler),
    )
    res = await brain.analyze_vulnerability_hypothesis_async(
        endpoint_url="http://target.local/search",
        param="q",
        payload="'",
        status_code=500,
        response_body="sqlite3.OperationalError: syntax error",
        category="SQLI",
    )
    assert res["is_vulnerable"] is True
    assert res["reasoning_mode"] == "heuristic"
    assert res["llm_fallback_reason"] is not None
    assert brain.stats["llm_fallbacks"] == 1
