"""AI reasoning provider (Groq).

The provider only turns a prompt into validated JSON. It executes nothing, reads no files and has
no tools: every operation the model asks for goes through the plan validator and the orchestrator.

Verified against https://console.groq.com/docs (2026-11): ``POST /openai/v1/chat/completions`` with
a Bearer key, ``response_format`` of type ``json_schema`` (strict on the models flagged below) or
``json_object``, ``reasoning_effort`` for GPT-OSS models, a ``usage`` block in every response,
``x-ratelimit-*`` headers and HTTP 429 with ``retry-after`` when limited.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from vulnix.core.config import AISettings
from vulnix.core.errors import VulnixError
from vulnix.utils.logging import audit

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
MAX_RATE_LIMIT_WAIT = 65.0  # tokens-per-minute windows reset within a minute; waiting once is better than failing
DEFAULT_TOKENS_PER_MINUTE = 8000  # assumed until the provider reports the account's real limit in its headers
# Reasoning and answer tokens count against the same per-minute limit as the prompt. A model that spends the
# whole allowance thinking returns an empty answer (seen live: `high` effort on an 8,000 tokens-per-minute
# plan produced 0 characters), so the room left for the completion grows with the effort.
RESERVED_FOR_ANSWER = {"low": 2000, "medium": 3200, "high": 5000}
# `auto`: spend the allowance where judgment is needed. A plan is a mapping from what a component contains to
# capabilities, is checked by the validator and completed by the coverage check, so it needs little thinking;
# reviewing findings and answering questions is where reasoning pays off.
AUTO_EFFORT = {"execution_plan": "low", "scan_review": "medium", "answer": "medium"}
_DURATION = re.compile(r"(?:(\d+)h)?(?:(\d+)m(?!s))?(?:([\d.]+)s)?(?:([\d.]+)ms)?")


def reset_seconds(value: str | None) -> float | None:
    """Groq's reset header ('7.66s', '1m2.5s', '350ms') as seconds; None when it cannot be read."""
    match = _DURATION.fullmatch((value or "").strip())
    if not match or not any(match.groups()):
        return None
    hours, minutes, seconds, millis = (float(g) if g else 0.0 for g in match.groups())
    return hours * 3600 + minutes * 60 + seconds + millis / 1000


class AIUnavailableError(VulnixError):
    """The AI provider could not be used (no key, network failure, rate limit, invalid output)."""


@dataclass(frozen=True)
class ModelInfo:
    context_tokens: int
    strict_json_schema: bool  # constrained decoding of a JSON schema
    json_schema: bool  # best-effort json_schema response format
    reasoning_effort: tuple[str, ...]  # accepted values; empty = parameter not supported


# Capabilities per model, from the Groq model and structured-output documentation.
MODELS: dict[str, ModelInfo] = {
    "openai/gpt-oss-120b": ModelInfo(131_072, True, True, ("low", "medium", "high")),
    "openai/gpt-oss-20b": ModelInfo(131_072, True, True, ("low", "medium", "high")),
    "qwen/qwen3.8-27b": ModelInfo(131_072, True, True, ()),
    "llama-3.3-70b-versatile": ModelInfo(131_072, False, False, ()),
    "llama-3.1-8b-instant": ModelInfo(131_072, False, False, ()),
}
UNKNOWN_MODEL = ModelInfo(32_000, False, False, ())  # conservative: plain JSON-object mode only


@dataclass
class Usage:
    requests: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    failures: int = 0
    by_model: dict[str, int] = field(default_factory=dict)

    def add(self, model: str, usage: dict[str, Any]) -> None:
        self.requests += 1
        self.prompt_tokens += _count(usage.get("prompt_tokens"))
        self.completion_tokens += _count(usage.get("completion_tokens"))
        self.by_model[model] = self.by_model.get(model, 0) + 1

    def as_dict(self) -> dict[str, Any]:
        return {"requests": self.requests, "prompt_tokens": self.prompt_tokens, "completion_tokens": self.completion_tokens,
                "failures": self.failures, "by_model": dict(self.by_model)}


class AIProvider(Protocol):
    name: str
    model: str
    usage: Usage

    async def complete_json(self, system: str, user: str, *, schema: dict[str, Any], schema_name: str) -> dict[str, Any]: ...


def estimate_tokens(text: str) -> int:
    """Cheap upper-bound estimate used to keep prompts inside the context window."""
    return len(text) // 3 + 1


class GroqProvider:
    name = "groq"

    def __init__(
        self,
        settings: AISettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.settings = settings
        self.model = settings.model
        self.usage = Usage()
        self._transport = transport
        self._sleep = sleep
        self.rate_limit: dict[str, str] = {}
        self.answered_by: str | None = None  # the model that produced the last answer (the fallback, when it stepped in)
        self.fallback_reason: str | None = None  # why the configured model did not answer, when a fallback did
        self._exhausted: dict[str, tuple[float, str]] = {}  # model -> (monotonic time it frees, reason): daily limit hit
        self._limits: dict[str, dict[str, str]] = {}  # last rate-limit headers per model (limits are per model)

    def prompt_budget(self, task: str | None = None) -> int:
        """Prompt tokens that fit both the model's context window and the account's tokens-per-minute limit.

        Groq rejects a request larger than the per-minute token limit outright (HTTP 413), and on the
        free plan that limit is far below the context window, so prompts are sized to it.
        """
        try:
            per_minute = int(float(self.rate_limit.get("x-ratelimit-limit-tokens", 0)))
        except (TypeError, ValueError):
            per_minute = 0
        context = MODELS.get(self.model, UNKNOWN_MODEL).context_tokens
        reserve = RESERVED_FOR_ANSWER.get(self.effort_for(task), RESERVED_FOR_ANSWER["medium"])
        return max(1200, int(min(context * 0.8, (per_minute or DEFAULT_TOKENS_PER_MINUTE) - reserve)))

    def effort_for(self, task: str | None) -> str:
        """Reasoning effort for a task: the configured value, or the per-task choice when it is `auto`."""
        configured = (self.settings.reasoning_effort or "auto").lower()
        if configured == "auto":
            return AUTO_EFFORT.get(task or "", "medium")
        return configured  # an unrecognised value is simply not sent (see _body)

    @staticmethod
    def configured(settings: AISettings) -> bool:
        return bool(os.environ.get(settings.api_key_env, "").strip())

    def _key(self) -> str:
        key = os.environ.get(self.settings.api_key_env, "").strip()
        if not key:
            raise AIUnavailableError(
                f"no Groq API key: set the {self.settings.api_key_env} environment variable (https://console.groq.com/keys)"
            )
        if not key.isascii() or not key.isprintable() or " " in key:  # would fail (and could leak) while building the header
            raise AIUnavailableError(
                f"the value of {self.settings.api_key_env} is not a usable Groq API key (it contains characters that cannot be "
                "sent in an HTTP header)"
            )
        return key

    def _body(self, model: str, system: str, user: str, schema: dict[str, Any], schema_name: str, *,
              relaxed: bool = False) -> dict[str, Any]:
        info = MODELS.get(model, UNKNOWN_MODEL)
        if relaxed:  # no constrained decoding: the schema is described in the prompt and checked locally afterwards
            info = ModelInfo(info.context_tokens, False, False, info.reasoning_effort)
        body: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0,
        }
        if info.json_schema:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": schema_name, "strict": info.strict_json_schema, "schema": schema},
            }
        else:  # JSON-object mode requires the word JSON in the prompt; the schema is given as text
            body["response_format"] = {"type": "json_object"}
            body["messages"][0]["content"] += "\n\nAnswer with one JSON object matching this JSON schema:\n" + json.dumps(schema)
        effort = "low" if relaxed else self.effort_for(schema_name)  # a retry after an empty answer thinks less
        if model != self.settings.model and (self.settings.reasoning_effort or "auto").lower() == "auto":
            effort = "low"  # seen live: the smaller fallback model returns an empty answer at medium effort
        if effort in info.reasoning_effort:
            body["reasoning_effort"] = effort
        return body

    async def complete_json(self, system: str, user: str, *, schema: dict[str, Any], schema_name: str) -> dict[str, Any]:
        """One reasoning request returning a JSON object. Raises AIUnavailableError on any failure."""
        key = self._key()
        models = list(dict.fromkeys([self.settings.model, self.settings.fallback_model]))
        last_error = "no attempt made"
        for model in models:
            until, reason = self._exhausted.get(model, (0.0, ""))
            if time.monotonic() < until:  # its daily allowance is known to be used up: do not spend a request asking again
                last_error = reason
                continue
            limit = MODELS.get(model, UNKNOWN_MODEL).context_tokens
            if estimate_tokens(system + user) > limit * 0.8:
                last_error = f"prompt too large for {model}"
                continue
            try:
                try:
                    data = await self._call(model, key, self._body(model, system, user, schema, schema_name))
                    self._answered(model, last_error)
                    return data
                except AIUnavailableError as exc:
                    if "HTTP 400" not in str(exc):
                        raise
                    # Groq answers 400 when the model's output fails constrained JSON validation; that is
                    # occasional, so ask once more without constrained decoding before giving up on the model.
                    self.usage.failures += 1
                    audit("ai_request_retry_relaxed", provider=self.name, model=model, error=str(exc)[:200])
                    data = await self._call(model, key, self._body(model, system, user, schema, schema_name, relaxed=True))
                    self._answered(model, last_error)
                    return data
            except AIUnavailableError as exc:
                last_error = str(exc)
                self.usage.failures += 1
                audit("ai_request_failed", provider=self.name, model=model, error=last_error[:200])
        raise AIUnavailableError(f"Groq request failed: {last_error}")

    def _answered(self, model: str, last_error: str) -> None:
        self.answered_by = model
        if model != self.settings.model:
            self.fallback_reason = last_error

    async def _call(self, model: str, key: str, body: dict[str, Any]) -> dict[str, Any]:
        attempts = max(1, self.settings.max_retries)
        await self._pace(model, body)
        async with httpx.AsyncClient(transport=self._transport, timeout=self.settings.timeout, trust_env=False) as client:
            for attempt in range(attempts):
                try:
                    resp = await client.post(GROQ_URL, json=body, headers={"Authorization": f"Bearer {key}"})
                except httpx.HTTPError as exc:
                    if attempt + 1 == attempts:
                        raise AIUnavailableError(f"network error ({type(exc).__name__})") from exc
                    await self._sleep(min(8.0, 0.5 * 2**attempt) + random.uniform(0, 0.3))
                    continue
                self.rate_limit = {k: v for k, v in resp.headers.items() if k.lower().startswith("x-ratelimit") or k.lower() == "retry-after"}
                self._limits[model] = self.rate_limit
                if resp.status_code == 429 or resp.status_code >= 500:
                    wait = _retry_after(resp.headers.get("retry-after"), attempt)
                    refill = reset_seconds(resp.headers.get("x-ratelimit-reset-tokens")) if resp.status_code == 429 else None
                    if refill and refill <= MAX_RATE_LIMIT_WAIT:
                        # `retry-after` covers the prompt only; the answer needs room too. Waiting once for the whole
                        # window beats three short waits that end on the smaller fallback model.
                        wait = max(wait, refill + 0.5)
                    if attempt + 1 == attempts or wait > MAX_RATE_LIMIT_WAIT:
                        if resp.status_code == 429:
                            reason = _limit_reason(resp, model, wait)
                            if wait > MAX_RATE_LIMIT_WAIT:
                                self._exhausted[model] = (time.monotonic() + wait, reason)
                            raise AIUnavailableError(reason)
                        raise AIUnavailableError(f"server error HTTP {resp.status_code} by Groq ({model})")
                    await self._sleep(wait)
                    continue
                if resp.status_code in (401, 403):
                    raise AIUnavailableError(f"Groq rejected the API key (HTTP {resp.status_code})")
                if resp.status_code == 413:
                    raise AIUnavailableError(
                        f"request too large for this Groq plan's tokens-per-minute limit ({model}); HTTP 413")
                if resp.status_code != 200:
                    raise AIUnavailableError(f"HTTP {resp.status_code} from Groq ({model}): {_error_detail(resp)}")
                return self._parse(model, resp)
        raise AIUnavailableError("retries exhausted")

    async def _pace(self, model: str, body: dict[str, Any]) -> None:
        """Wait for the per-minute token window when the previous answer says this request would not fit.

        On a small plan two requests in the same minute exceed the allowance; the second is then rejected or
        comes back empty. The headers of the last response say how much is left and when it refills.
        """
        seen = self._limits.get(model, {})
        try:
            remaining = int(float(seen["x-ratelimit-remaining-tokens"]))
        except (KeyError, TypeError, ValueError):
            return
        wait = reset_seconds(seen.get("x-ratelimit-reset-tokens"))
        effort = body.get("reasoning_effort", "medium")
        needed = estimate_tokens("".join(m["content"] for m in body["messages"])) + RESERVED_FOR_ANSWER.get(effort, 3200)
        if wait and needed > remaining and wait <= MAX_RATE_LIMIT_WAIT:
            audit("ai_rate_limit_wait", provider=self.name, model=model, seconds=round(wait, 1))
            await self._sleep(wait + 0.5)

    def _parse(self, model: str, resp: httpx.Response) -> dict[str, Any]:
        try:
            payload = resp.json()
            content = payload["choices"][0]["message"]["content"]
            data = json.loads(content)
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise AIUnavailableError(f"{model} returned a response that is not valid JSON") from exc
        if not isinstance(data, dict):
            raise AIUnavailableError(f"{model} returned JSON that is not an object")
        usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}  # accounting only: junk never fails a request
        self.usage.add(model, usage)
        audit("ai_request", provider=self.name, model=model, prompt_tokens=_count(usage.get("prompt_tokens")),
              completion_tokens=_count(usage.get("completion_tokens")))
        return data


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _error_detail(resp: httpx.Response) -> str:
    """Groq's own explanation of an error ({"error": {"message", "code"}}), bounded. Contains no credentials."""
    try:
        error = resp.json().get("error") or {}
        text = f"{error.get('code') or error.get('type') or 'error'}: {error.get('message') or ''}"
        generated = error.get("failed_generation")
        if isinstance(generated, str):  # say whether the model's answer was cut off; never quote it
            ending = "complete" if generated.rstrip().endswith("}") else "cut off before the end"
            text += f" [model output: {len(generated)} characters, {ending}]"
    except (ValueError, AttributeError):
        text = "no error detail in the response"
    return " ".join(text.split())[:300]


def _limit_reason(resp: httpx.Response, model: str, wait: float) -> str:
    """Which Groq limit was hit and when it frees, from Groq's own message. Never includes the account id."""
    try:
        message = str((resp.json().get("error") or {}).get("message") or "").lower()
    except (ValueError, AttributeError):
        message = ""
    when = f"; it frees in about {max(1, round(wait / 60))} min" if wait > MAX_RATE_LIMIT_WAIT else ""
    if "per day" in message:
        what = "tokens" if "tokens per day" in message else "requests"
        return f"the daily {what} allowance of this Groq plan for {model} is used up{when}"
    return f"rate limited by Groq ({model}){when}"


def _retry_after(value: str | None, attempt: int) -> float:
    try:
        return max(0.0, float(value)) if value is not None else min(8.0, 0.5 * 2**attempt)
    except ValueError:
        return min(8.0, 0.5 * 2**attempt)
