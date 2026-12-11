import json

import httpx
import pytest

from logguard.ai import ADVICE, Provider, enrich
from logguard.engine import ScanOptions, scan


@pytest.mark.parametrize("kind", ["openai", "anthropic", "ollama"])
def test_provider_protocol_privacy_and_usage(checkout, kind):
    issues = scan(str(checkout), ScanOptions(ai=False))["issues"]
    captured = []

    def send(request):
        captured.append(request.url.path)
        body = json.loads(request.content)
        prompt = body["messages"][-1]["content"]
        assert "Repository.java" not in prompt
        assert "getLogger" not in prompt
        assert "request.headers.authorization" not in prompt
        assert "https://" not in prompt
        if kind == "anthropic":
            answer = {
                "content": [{"type": "text", "text": '{"items":[{"index":0,"advice":"fallback"}]}'}],
                "usage": {"input_tokens": 155, "output_tokens": 17},
            }
        else:
            answer = {
                "choices": [{"message": {"content": '{"items":[{"index":0,"advice":"fallback"}]}'}}],
                "usage": {"prompt_tokens": 155, "completion_tokens": 17},
            }
        return httpx.Response(200, json=answer)

    provider = Provider(kind, "https://provider.test/v1", "test-model", "hidden")
    result = enrich(issues, enabled=True, provider=provider, transport=httpx.MockTransport(send))
    assert result["requests"] == 2
    assert result["enriched"] == 2
    assert result["input_tokens"] == 310
    assert result["output_tokens"] == 34
    assert result["usage_reported"]
    assert issues[0]["ai_advice"] == ADVICE["fallback"]
    assert set(captured) == {"/v1/messages" if kind == "anthropic" else "/v1/chat/completions"}


def test_malformed_provider_response_ignored_and_retries(checkout, monkeypatch):
    issues = scan(str(checkout), ScanOptions(ai=False))["issues"][:1]
    count = 0

    def send(_request):
        nonlocal count
        count += 1
        if count == 1:
            return httpx.Response(429)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '{"items":[{"index":0,"advice":"inject code here","extra":"secret"}]}'
                        }
                    }
                ]
            },
        )

    monkeypatch.setattr("logguard.ai.time.sleep", lambda _seconds: None)
    result = enrich(
        issues,
        enabled=True,
        provider=Provider("openai", "https://provider.test", "test", "hidden"),
        transport=httpx.MockTransport(send),
    )
    assert result["requests"] == 2
    assert result["enriched"] == 0
    assert "ai_advice" not in issues[0]
