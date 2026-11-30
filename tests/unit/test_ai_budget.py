"""Prompt sizing for provider token limits, and project matching for stored scans."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from vulnix.ai.brain import Brain
from vulnix.ai.provider import AIUnavailableError, GroqProvider, Usage, estimate_tokens
from vulnix.ai.session import same_project
from vulnix.core.config import AISettings


class Sized:
    name, model = "fake", "fake-model"

    def __init__(self, budget, fail_first=False):
        self.usage, self.budget, self.fail_first, self.sent = Usage(), budget, fail_first, []

    def prompt_budget(self):
        return self.budget

    async def complete_json(self, system, user, *, schema, schema_name):
        self.sent.append(user)
        if self.fail_first and len(self.sent) == 1:
            raise AIUnavailableError("request too large for this Groq plan's tokens-per-minute limit (m); HTTP 413")
        return {"answer": "ok", "finding_ids": [], "confidence": "low", "limits": ""}


def rows(n):
    return [{"id": f"SEC-{i:05d}", "title": "x" * 150, "severity": "HIGH", "cves": [], "known_exploited": False} for i in range(1, n + 1)]


async def test_findings_are_dropped_lowest_ranked_first_until_the_prompt_fits():
    provider = Sized(budget=3000)
    await Brain(provider).ask("q", {"findings": rows(200), "findings_total": 200, "failures": [{"capability": "source_scan"}]}, set())
    sent = json.loads(provider.sent[0])["untrusted_data"]
    assert estimate_tokens(provider.sent[0]) <= 3000
    kept = [r["id"] for r in sent["findings"]]
    assert 0 < len(kept) < 200 and kept == [f"SEC-{i:05d}" for i in range(1, len(kept) + 1)]  # the top of the ranking is kept
    assert sent["findings_omitted_for_size"] == 200 - len(kept) and sent["findings_shown"] == len(kept)
    assert sent["failures"] == [{"capability": "source_scan"}]  # facts about failures are never trimmed
    assert "known_exploited" not in sent["findings"][0] and "cves" not in sent["findings"][0]  # empty values are not sent


async def test_small_context_is_sent_whole_and_no_budget_means_no_trimming():
    provider = Sized(budget=50_000)
    await Brain(provider).ask("q", {"findings": rows(5)}, set())
    sent = json.loads(provider.sent[0])["untrusted_data"]
    assert len(sent["findings"]) == 5 and "findings_omitted_for_size" not in sent

    class NoBudget(Sized):
        prompt_budget = None

    plain = NoBudget(budget=0)
    await Brain(plain).ask("q", {"findings": rows(300)}, set())
    assert len(json.loads(plain.sent[0])["untrusted_data"]["findings"]) == 120  # only clean()'s own list cap applies


async def test_too_large_error_is_retried_once_with_half_the_context():
    provider = Sized(budget=6000, fail_first=True)
    await Brain(provider).ask("q", {"findings": rows(200)}, set())
    assert len(provider.sent) == 2 and estimate_tokens(provider.sent[1]) <= 3000 < estimate_tokens(provider.sent[0])


def test_prompt_budget_follows_the_reported_limit_and_the_reasoning_effort():
    provider = GroqProvider(AISettings())  # reasoning_effort "auto"
    assert provider.effort_for("execution_plan") == "low" and provider.effort_for("scan_review") == "medium"
    assert provider.prompt_budget("scan_review") == 4800  # 8000 assumed - 3200 reserved for a medium-effort answer
    assert provider.prompt_budget("execution_plan") == 6000  # planning needs little thinking: more room for the project
    provider.rate_limit = {"x-ratelimit-limit-tokens": "30000"}
    assert provider.prompt_budget("scan_review") == 26800
    provider.rate_limit = {"x-ratelimit-limit-tokens": "1000000"}
    assert provider.prompt_budget("scan_review") == int(131_072 * 0.8)  # never beyond the model's context window
    provider.rate_limit = {"x-ratelimit-limit-tokens": "garbage"}
    assert provider.prompt_budget("scan_review") == 4800
    provider.rate_limit = {"x-ratelimit-limit-tokens": "2000"}
    assert provider.prompt_budget("scan_review") == 1200  # floor
    forced = GroqProvider(AISettings(reasoning_effort="high"))
    assert forced.effort_for("scan_review") == "high" and forced.prompt_budget("scan_review") == 3000
    assert GroqProvider(AISettings(reasoning_effort="low")).prompt_budget("scan_review") == 6000


async def test_effort_is_chosen_per_task_and_lowered_on_the_relaxed_retry(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + "unit" * 8)
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        if len(bodies) == 2:  # the review's first attempt comes back empty, as seen live with too much reasoning
            return httpx.Response(400, json={"error": {"code": "json_validate_failed", "message": "Failed to validate JSON", "failed_generation": ""}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}], "usage": {}})

    provider = GroqProvider(AISettings(), transport=httpx.MockTransport(handler))
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="execution_plan")
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="scan_review")
    assert [b["reasoning_effort"] for b in bodies] == ["low", "medium", "low"]
    assert bodies[2]["response_format"] == {"type": "json_object"}


async def test_http_413_and_400_carry_groqs_own_explanation(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + "unit" * 8)
    answers = iter([httpx.Response(413, json={"error": {"message": "Request too large", "code": "rate_limit_exceeded"}}),
                    httpx.Response(413, json={"error": {"message": "Request too large", "code": "rate_limit_exceeded"}})])
    provider = GroqProvider(AISettings(), transport=httpx.MockTransport(lambda request: next(answers)))
    try:
        await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="x")
        raise AssertionError("expected AIUnavailableError")
    except AIUnavailableError as exc:
        assert "too large" in str(exc) and "gsk_" not in str(exc)
    bad = GroqProvider(AISettings(fallback_model="openai/gpt-oss-120b"), transport=httpx.MockTransport(
        lambda request: httpx.Response(400, json={"error": {"message": "Failed to validate JSON", "code": "json_validate_failed"}})))
    try:
        await bad.complete_json("s", "u", schema={"type": "object"}, schema_name="x")
        raise AssertionError("expected AIUnavailableError")
    except AIUnavailableError as exc:
        assert "json_validate_failed: Failed to validate JSON" in str(exc)


def test_stored_scans_are_matched_to_the_exact_project():
    root = Path("/x/shop")
    stored = str(root)  # scans are stored under the platform's own spelling of the path
    assert same_project(stored, root) and same_project(f"{stored} + https://a.example", root)
    assert not same_project(stored + "2", root) and not same_project(str(root / "sub"), root)
    assert not same_project(str(root.parent), root)


def test_reset_header_is_read_in_every_format_groq_uses():
    from vulnix.ai.provider import reset_seconds
    assert reset_seconds("7.66s") == 7.66 and reset_seconds("1m2.5s") == 62.5 and reset_seconds("350ms") == 0.35
    assert reset_seconds("1h0m1s") == 3601 and reset_seconds(None) is None and reset_seconds("soon") is None and reset_seconds("") is None


async def test_second_request_waits_for_the_token_window_instead_of_failing(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + "unit" * 8)
    slept = []

    async def sleep(seconds):
        slept.append(seconds)

    def handler(request):
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}], "usage": {}},
                              headers={"x-ratelimit-remaining-tokens": "1500", "x-ratelimit-reset-tokens": "41.5s"})

    provider = GroqProvider(AISettings(), transport=httpx.MockTransport(handler), sleep=sleep)
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="execution_plan")
    assert slept == []  # nothing known about the window before the first answer
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="scan_review")
    assert slept == [42.0]  # 1500 tokens left cannot hold a review: wait for the refill
    provider._limits["openai/gpt-oss-120b"] = {"x-ratelimit-remaining-tokens": "7900", "x-ratelimit-reset-tokens": "1s"}
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="scan_review")
    assert slept == [42.0]  # enough left: no wait
    provider._limits["openai/gpt-oss-120b"] = {"x-ratelimit-remaining-tokens": "10", "x-ratelimit-reset-tokens": "5m0s"}
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="scan_review")
    assert slept == [42.0]  # a refill that far away is not waited for; the request is tried and judged by Groq


async def test_rate_limited_request_waits_once_for_the_whole_window_and_stays_on_the_main_model(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + "unit" * 8)
    slept, models = [], []

    async def sleep(seconds):
        slept.append(seconds)

    def handler(request):
        models.append(json.loads(request.content)["model"])
        if len(models) == 1:
            return httpx.Response(429, json={"error": {"message": "rate limit"}},
                                  headers={"retry-after": "4", "x-ratelimit-reset-tokens": "38s"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}], "usage": {}})

    provider = GroqProvider(AISettings(), transport=httpx.MockTransport(handler), sleep=sleep)
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="scan_review")
    assert slept == [38.5] and models == ["openai/gpt-oss-120b"] * 2


async def test_daily_limit_is_named_and_the_fallback_answer_is_attributed_to_the_model_that_gave_it(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + "unit" * 8)
    bodies = []

    def handler(request):
        body = json.loads(request.content)
        bodies.append(body)
        if body["model"] == "openai/gpt-oss-120b":
            return httpx.Response(429, headers={"retry-after": "1230"}, json={"error": {"message": (
                "Rate limit reached for model in organization `org_SECRETID` on tokens per day (TPD): Limit 200000")}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}], "usage": {}})

    provider = GroqProvider(AISettings(), transport=httpx.MockTransport(handler))
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="scan_review")
    assert provider.answered_by == "openai/gpt-oss-20b"
    assert provider.fallback_reason == ("the daily tokens allowance of this Groq plan for openai/gpt-oss-120b is used up; "
                                        "it frees in about 20 min")
    assert "org_" not in provider.fallback_reason
    assert [b["reasoning_effort"] for b in bodies] == ["medium", "low"]  # the fallback model thinks less under `auto`
    await provider.complete_json("s", "u", schema={"type": "object"}, schema_name="scan_review")
    assert [b["model"] for b in bodies][2:] == ["openai/gpt-oss-20b"]  # the exhausted model is not asked again
