"""GroqProvider against an in-process httpx.MockTransport: nothing here touches the network."""

from __future__ import annotations

import json

import httpx
import pytest

from vulnix.ai import provider as provider_mod
from vulnix.ai.provider import GROQ_URL, AIUnavailableError, GroqProvider, Usage, estimate_tokens
from vulnix.core.config import AISettings

KEY = "gsk_test_SECRET_key_0123456789"
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}


def ok_response(content: object = None, usage: object = None, **kwargs) -> httpx.Response:
    text = json.dumps({"ok": True}) if content is None else content
    body = {"choices": [{"message": {"role": "assistant", "content": text}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7} if usage is None else usage}
    return httpx.Response(200, json=body, **kwargs)


class Server:
    """Scripted Groq endpoint: each request pops the next response; the last one repeats."""

    def __init__(self, *responses: object) -> None:
        self.responses = list(responses) or [ok_response()]
        self.requests: list[httpx.Request] = []
        self.sleeps: list[float] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        item = self.responses[min(len(self.requests), len(self.responses)) - 1]
        if isinstance(item, Exception):
            raise item
        return item

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)

    def bodies(self) -> list[dict]:
        return [json.loads(r.content) for r in self.requests]

    def provider(self, **settings) -> GroqProvider:
        return GroqProvider(AISettings(**settings), transport=httpx.MockTransport(self.handler), sleep=self.sleep)


@pytest.fixture(autouse=True)
def key(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", KEY)


@pytest.fixture
def audits(monkeypatch):
    seen: list[tuple[str, dict]] = []
    monkeypatch.setattr(provider_mod, "audit", lambda event, **fields: seen.append((event, fields)))
    return seen


async def ask(p: GroqProvider, system: str = "You answer in JSON.", user: str = '{"task": "x"}') -> dict:
    return await p.complete_json(system, user, schema=SCHEMA, schema_name="execution_plan")


# ------------------------------------------------------------------ request shape
async def test_strict_schema_model_request_body():
    server = Server()
    out = await ask(server.provider(model="openai/gpt-oss-120b", reasoning_effort="high"))
    assert out == {"ok": True}
    (request,) = server.requests
    assert str(request.url) == GROQ_URL and request.method == "POST"
    body = server.bodies()[0]
    assert body["model"] == "openai/gpt-oss-120b"
    assert body["response_format"] == {"type": "json_schema", "json_schema": {"name": "execution_plan", "strict": True, "schema": SCHEMA}}
    assert body["reasoning_effort"] == "high"
    assert body["temperature"] == 0
    assert body["messages"] == [{"role": "system", "content": "You answer in JSON."}, {"role": "user", "content": '{"task": "x"}'}]
    assert "tools" not in body and "tool_choice" not in body  # the model is given no tools at all


async def test_reasoning_effort_omitted_when_model_does_not_support_it():
    server = Server()
    await ask(server.provider(model="qwen/qwen3.8-27b"))
    body = server.bodies()[0]
    assert "reasoning_effort" not in body
    assert body["response_format"]["type"] == "json_schema"


async def test_invalid_reasoning_effort_value_is_not_sent():
    server = Server()
    await ask(server.provider(model="openai/gpt-oss-120b", reasoning_effort="ludicrous"))
    assert "reasoning_effort" not in server.bodies()[0]


async def test_unknown_model_uses_json_object_mode_with_schema_in_system_prompt():
    server = Server()
    await ask(server.provider(model="somebody/new-model-1b", fallback_model="somebody/new-model-1b"))
    body = server.bodies()[0]
    assert body["response_format"] == {"type": "json_object"}
    assert "reasoning_effort" not in body
    system = body["messages"][0]["content"]
    assert system.startswith("You answer in JSON.")
    assert "JSON" in system and json.dumps(SCHEMA) in system
    assert body["messages"][1]["content"] == '{"task": "x"}'  # the user message is not altered


async def test_authorization_header_is_bearer_key():
    server = Server()
    await ask(server.provider())
    assert server.requests[0].headers["authorization"] == f"Bearer {KEY}"
    assert KEY not in server.requests[0].content.decode()


async def test_key_is_stripped_of_whitespace(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", f"  {KEY}\n")
    server = Server()
    await ask(server.provider())
    assert server.requests[0].headers["authorization"] == f"Bearer {KEY}"


# ------------------------------------------------------------------ key handling
async def test_no_key_configured(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY")
    server = Server()
    assert GroqProvider.configured(AISettings()) is False
    with pytest.raises(AIUnavailableError, match="GROQ_API_KEY"):
        await ask(server.provider())
    assert server.requests == []


@pytest.mark.parametrize("value", ["", "   ", "\n"])
async def test_blank_key_is_not_configured(monkeypatch, value):
    monkeypatch.setenv("GROQ_API_KEY", value)
    server = Server()
    assert GroqProvider.configured(AISettings()) is False
    with pytest.raises(AIUnavailableError):
        await ask(server.provider())
    assert server.requests == []


async def test_custom_key_env_variable(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY")
    monkeypatch.setenv("MY_GROQ", "other-key")
    assert GroqProvider.configured(AISettings(api_key_env="MY_GROQ")) is True
    server = Server()
    await ask(server.provider(api_key_env="MY_GROQ"))
    assert server.requests[0].headers["authorization"] == "Bearer other-key"


@pytest.mark.parametrize("status", [401, 403])
async def test_rejected_key_mentions_key_without_revealing_it(status, audits):
    server = Server(httpx.Response(status, json={"error": {"message": f"Invalid API Key {KEY}"}}))
    with pytest.raises(AIUnavailableError) as info:
        await ask(server.provider())
    message = str(info.value)
    assert "API key" in message and str(status) in message
    assert KEY not in message and KEY not in repr(info.value)
    assert KEY not in repr(audits)
    assert server.sleeps == []  # an authentication failure is not retried on the same model


async def test_key_never_reaches_audit_log_or_exceptions(audits):
    failures = [
        Server(httpx.ConnectError(f"cannot connect with {KEY}")),
        Server(httpx.Response(500, text=KEY)),
        Server(httpx.Response(429, text=KEY, headers={"retry-after": "1"})),
        Server(httpx.Response(404, text=KEY)),
        Server(ok_response(content=f"not json {KEY}")),
        Server(ok_response(content=json.dumps([KEY]))),
    ]
    for server in failures:
        with pytest.raises(AIUnavailableError) as info:
            await ask(server.provider())
        chain, exc = [], info.value
        while exc is not None:
            chain.append(str(exc))
            exc = exc.__cause__
        assert KEY not in str(info.value), str(info.value)
        assert KEY not in chain[0]
    ok = Server()
    await ask(ok.provider())
    assert audits, "requests are audited"
    assert KEY not in repr(audits)
    assert {event for event, _ in audits} == {"ai_request_failed", "ai_request"}


async def test_non_ascii_key_fails_cleanly_without_leaking(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_ключ_secret")
    server = Server()
    with pytest.raises(AIUnavailableError) as info:
        await ask(server.provider())
    assert "gsk_ключ_secret" not in str(info.value)


# ------------------------------------------------------------------ retries and failures
async def test_429_with_retry_after_is_retried_then_succeeds():
    server = Server(httpx.Response(429, headers={"retry-after": "2"}), ok_response())
    p = server.provider()
    assert await ask(p) == {"ok": True}
    assert len(server.requests) == 2
    assert server.sleeps == [2.0]
    assert p.usage.requests == 1 and p.usage.failures == 0


async def test_429_beyond_wait_cap_is_not_waited_for():
    server = Server(httpx.Response(429, headers={"retry-after": "3600"}))
    p = server.provider(fallback_model="openai/gpt-oss-120b")  # no second model
    with pytest.raises(AIUnavailableError, match="rate limited"):
        await ask(p)
    assert len(server.requests) == 1 and server.sleeps == []
    assert p.usage.failures == 1 and p.usage.requests == 0


async def test_repeated_429_gives_up_after_max_retries():
    server = Server(httpx.Response(429, headers={"retry-after": "1"}))
    p = server.provider(max_retries=3, fallback_model="openai/gpt-oss-120b")
    with pytest.raises(AIUnavailableError, match="rate limited"):
        await ask(p)
    assert len(server.requests) == 3
    assert server.sleeps == [1.0, 1.0]


async def test_429_without_retry_after_uses_bounded_backoff():
    server = Server(httpx.Response(429), httpx.Response(429), ok_response())
    await ask(server.provider(max_retries=3))
    assert server.sleeps == [0.5, 1.0]


async def test_5xx_is_retried_then_succeeds():
    server = Server(httpx.Response(503), httpx.Response(500), ok_response())
    assert await ask(server.provider(max_retries=3)) == {"ok": True}
    assert len(server.requests) == 3 and len(server.sleeps) == 2


async def test_5xx_forever_reports_server_error():
    server = Server(httpx.Response(502))
    with pytest.raises(AIUnavailableError, match="server error HTTP 502"):
        await ask(server.provider(max_retries=2, fallback_model="openai/gpt-oss-120b"))
    assert len(server.requests) == 2


async def test_network_error_is_retried_then_reported():
    server = Server(httpx.ConnectError("boom"))
    with pytest.raises(AIUnavailableError, match="network error"):
        await ask(server.provider(max_retries=2, fallback_model="openai/gpt-oss-120b"))
    assert len(server.requests) == 2 and len(server.sleeps) == 1
    recovered = Server(httpx.ReadTimeout("slow"), ok_response())
    assert await ask(recovered.provider()) == {"ok": True}


async def test_unexpected_status_is_not_retried():
    server = Server(httpx.Response(404, json={"error": "bad request"}))
    with pytest.raises(AIUnavailableError, match="HTTP 404"):
        await ask(server.provider(fallback_model="openai/gpt-oss-120b"))
    assert len(server.requests) == 1


async def test_max_retries_zero_still_makes_one_attempt():
    server = Server()
    assert await ask(server.provider(max_retries=0)) == {"ok": True}


@pytest.mark.parametrize("response", [
    ok_response(content="this is not json"),
    ok_response(content="[1, 2, 3]"),
    ok_response(content='"just a string"'),
    ok_response(content="null"),
    ok_response(content="42"),
    httpx.Response(200, json={"choices": []}),
    httpx.Response(200, json={"usage": {}}),
    httpx.Response(200, json={"choices": [{"message": {}}]}),
    httpx.Response(200, json={"choices": [{"message": {"content": None}}]}),
    httpx.Response(200, json=["not", "an", "object"]),
    httpx.Response(200, json={"choices": "nope"}),
    httpx.Response(200, text="<html>gateway</html>"),
], ids=["not-json", "array", "string", "null", "number", "no-choices", "missing-choices", "no-content", "null-content",
        "payload-array", "choices-string", "html"])
async def test_unusable_response_raises_ai_unavailable(response):
    server = Server(response)
    p = server.provider(fallback_model="openai/gpt-oss-120b")
    with pytest.raises(AIUnavailableError):
        await ask(p)
    assert p.usage.requests == 0 and p.usage.failures == 1


@pytest.mark.parametrize("usage", ["a string", {"prompt_tokens": "many"}, [1, 2], {"prompt_tokens": None}, 7])
async def test_malformed_usage_block_does_not_fail_the_request(usage):
    """Token accounting is bookkeeping: a junk usage block must not turn a valid answer into a crash."""
    server = Server(ok_response(usage=usage))
    p = server.provider(fallback_model="openai/gpt-oss-120b")
    assert await ask(p) == {"ok": True}
    assert p.usage.requests == 1 and p.usage.prompt_tokens == 0


# ------------------------------------------------------------------ fallback model, usage, limits
async def test_fallback_model_is_tried_when_primary_fails(audits):
    server = Server(httpx.Response(404), ok_response())
    p = server.provider(model="openai/gpt-oss-120b", fallback_model="llama-3.3-70b-versatile")
    assert await ask(p) == {"ok": True}
    bodies = server.bodies()
    assert [b["model"] for b in bodies] == ["openai/gpt-oss-120b", "llama-3.3-70b-versatile"]
    assert bodies[1]["response_format"] == {"type": "json_object"}  # request rebuilt for the fallback's capabilities
    assert "reasoning_effort" not in bodies[1]
    assert p.usage.failures == 1 and p.usage.requests == 1
    assert p.usage.by_model == {"llama-3.3-70b-versatile": 1}
    assert [event for event, _ in audits] == ["ai_request_failed", "ai_request"]


async def test_both_models_failing_raises_with_last_error():
    server = Server(httpx.Response(404), httpx.Response(401))
    p = server.provider()
    with pytest.raises(AIUnavailableError, match="API key"):
        await ask(p)
    assert len(server.requests) == 2 and p.usage.failures == 2


async def test_same_fallback_model_is_not_tried_twice():
    server = Server(httpx.Response(404))
    with pytest.raises(AIUnavailableError):
        await ask(server.provider(model="openai/gpt-oss-20b", fallback_model="openai/gpt-oss-20b"))
    assert len(server.requests) == 1


async def test_usage_counters_accumulate():
    server = Server(ok_response(usage={"prompt_tokens": 100, "completion_tokens": 20}),
                    ok_response(usage={"prompt_tokens": 5, "completion_tokens": 1}),
                    ok_response(usage={}))
    p = server.provider()
    for _ in range(3):
        await ask(p)
    assert p.usage.as_dict() == {"requests": 3, "prompt_tokens": 105, "completion_tokens": 21, "failures": 0,
                                 "by_model": {"openai/gpt-oss-120b": 3}}


def test_usage_add_tolerates_missing_and_null_counts():
    usage = Usage()
    usage.add("m", {})
    usage.add("m", {"prompt_tokens": None, "completion_tokens": 3})
    assert (usage.requests, usage.prompt_tokens, usage.completion_tokens, usage.by_model) == (2, 0, 3, {"m": 2})


async def test_prompt_larger_than_context_window_is_refused_without_network_call():
    server = Server()
    p = server.provider()
    huge = "x" * (131_072 * 3)  # far beyond 80 % of the window for both configured models
    with pytest.raises(AIUnavailableError, match="too large"):
        await p.complete_json("system", huge, schema=SCHEMA, schema_name="scan_review")
    assert server.requests == []
    assert p.usage.requests == 0


async def test_prompt_too_large_for_unknown_primary_falls_back_to_bigger_model():
    server = Server()
    p = server.provider(model="tiny/unknown", fallback_model="openai/gpt-oss-20b")
    await p.complete_json("system", "x" * 120_000, schema=SCHEMA, schema_name="scan_review")  # ~40k tokens > 32k * 0.8
    assert [b["model"] for b in server.bodies()] == ["openai/gpt-oss-20b"]


def test_estimate_tokens_is_an_upper_bound_for_plain_text():
    assert estimate_tokens("") == 1
    assert estimate_tokens("a" * 300) == 101


async def test_rate_limit_headers_are_recorded():
    server = Server(ok_response(headers={"x-ratelimit-remaining-requests": "13", "x-other": "1"}))
    p = server.provider()
    await ask(p)
    assert p.rate_limit == {"x-ratelimit-remaining-requests": "13"}


async def test_provider_does_not_use_environment_proxies(monkeypatch):
    """trust_env is off: HTTP(S)_PROXY from the environment must not be able to reroute the key."""
    created: list[dict] = []
    real = httpx.AsyncClient

    def spy(**kwargs):
        created.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(provider_mod.httpx, "AsyncClient", spy)
    server = Server()
    await ask(server.provider())
    assert created and all(k["trust_env"] is False for k in created)


async def test_http_400_is_retried_once_without_constrained_decoding():
    """Groq answers 400 when the model's output fails strict JSON validation: one relaxed retry, then the answer."""
    server = Server(httpx.Response(400, json={"error": {"code": "json_validate_failed", "message": "Failed to validate JSON"}}), ok_response())
    p = server.provider()
    assert await ask(p) == {"ok": True}
    first, second = server.bodies()
    assert first["response_format"]["type"] == "json_schema" and second["response_format"] == {"type": "json_object"}
    assert "JSON schema" in second["messages"][0]["content"] and second["model"] == first["model"]
    assert p.usage.failures == 1 and p.usage.requests == 1
