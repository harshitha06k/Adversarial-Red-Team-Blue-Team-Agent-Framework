"""AI providers: Groq (primary cloud), generic OpenAI-compatible, Ollama (local).

All HTTP goes through an injectable ``Transport`` so tests use mocked responses and
never need a real key or network. Real runs use the stdlib urllib transport.

Reliability features (all providers):
* request timeout; bounded retries with exponential backoff for timeouts, 429 and 5xx;
* ``Retry-After`` honoured (capped) on 429;
* 401/403 -> ``auth`` error, never retried;
* malformed/empty responses -> ``invalid_response``;
* every request (success or failure) is recorded in the UsageTracker with tokens,
  latency, attempts and rate-limit headers. API keys are never logged.
"""

from __future__ import annotations

import json
import time
from typing import Any, Callable

from arb_config import Secret

from .base import CompletionResult, ProviderError, Transport
from .http import urllib_transport
from .usage import TRACKER, UsageTracker

RETRYABLE = {"timeout", "rate_limit", "server", "unavailable"}
MAX_BACKOFF_S = 20.0


def _rate_limit_headers(headers: dict[str, str]) -> dict[str, Any]:
    keys = ("x-ratelimit-limit-requests", "x-ratelimit-remaining-requests", "x-ratelimit-reset-requests",
            "x-ratelimit-limit-tokens", "x-ratelimit-remaining-tokens", "x-ratelimit-reset-tokens", "retry-after")
    return {k: headers[k] for k in keys if k in headers}


def _classify_status(status: int, body: bytes, headers: dict[str, str]) -> ProviderError:
    try:
        msg = json.loads(body.decode("utf-8", "replace")).get("error", {})
        msg = msg.get("message") if isinstance(msg, dict) else str(msg)
    except Exception:
        msg = body[:200].decode("utf-8", "replace")
    msg = msg or f"HTTP {status}"
    if status in (401, 403):
        return ProviderError("auth", f"authentication failed (HTTP {status}): {msg}", status=status)
    if status == 404:
        return ProviderError("model_unavailable", f"model or endpoint not found (HTTP 404): {msg}", status=status)
    if status == 429:
        ra = headers.get("retry-after")
        try:
            retry_after = float(ra) if ra is not None else None
        except ValueError:
            retry_after = None
        return ProviderError("rate_limit", f"rate limited (HTTP 429): {msg}", status=status, retry_after=retry_after)
    if status in (400, 413, 422):
        return ProviderError("bad_request", f"request rejected (HTTP {status}): {msg}", status=status)
    if status >= 500:
        return ProviderError("server", f"provider error (HTTP {status}): {msg}", status=status)
    return ProviderError("server", f"unexpected HTTP {status}: {msg}", status=status)


class OpenAICompatibleProvider:
    """Chat-completions client for any OpenAI-compatible API (Groq is a subclass)."""

    name = "openai_compatible"
    source = "openai_compatible"

    def __init__(self, *, api_key: Secret | str | None, model: str, base_url: str, timeout_s: float = 30.0,
                 max_retries: int = 2, transport: Transport | None = None, tracker: UsageTracker | None = None,
                 sleep: Callable[[float], None] = time.sleep, source_label: str | None = None) -> None:
        self._key = api_key if isinstance(api_key, Secret) else Secret(api_key or "")
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_s = float(timeout_s)
        self.max_retries = max(0, int(max_retries))
        self.transport = transport or urllib_transport
        self.tracker = tracker or TRACKER
        self.sleep = sleep
        if source_label:
            self.source = source_label

    # -- helpers -------------------------------------------------------------------
    @property
    def configured(self) -> bool:
        return self._key.is_set()

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._key.get()}", "Content-Type": "application/json",
                "Accept": "application/json", "User-Agent": "AutoRedBlue/2.0"}

    def __repr__(self) -> str:
        return f"{type(self).__name__}(model={self.model!r}, base_url={self.base_url!r}, key={self._key.masked()})"

    def _request(self, method: str, path: str, payload: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, str]]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        status, headers, data = self.transport(method, self.base_url + path, self._headers(), body, self.timeout_s)
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        if status >= 300:
            raise _classify_status(status, data or b"", headers)
        try:
            return json.loads((data or b"").decode("utf-8")), headers
        except ValueError as e:
            raise ProviderError("invalid_response", "response body is not valid JSON") from e

    # -- API -----------------------------------------------------------------------
    def complete(self, messages: list[dict[str, str]], *, temperature: float = 0.2, max_tokens: int = 1024,
                 json_mode: bool = False, purpose: str = "chat") -> CompletionResult:
        if not self.configured:
            self.tracker.record(provider=self.name, model=self.model, source=self.source, purpose=purpose, ok=False,
                                latency_ms=0.0, attempts=0, error_kind="not_configured", error="API key not set")
            raise ProviderError("not_configured", f"{self.name} API key is not configured")
        payload: dict[str, Any] = {"model": self.model, "messages": messages, "temperature": temperature,
                                   "max_completion_tokens": max_tokens}
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        attempts, t0, last_rl = 0, time.perf_counter(), {}
        json_mode_dropped = False
        while True:
            attempts += 1
            try:
                data, headers = self._request("POST", "/chat/completions", payload)
                last_rl = _rate_limit_headers(headers)
                choice = (data.get("choices") or [None])[0]
                if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
                    raise ProviderError("invalid_response", "response has no choices[0].message")
                text = choice["message"].get("content")
                if not isinstance(text, str) or not text.strip():
                    raise ProviderError("invalid_response", "model returned empty content")
                usage = data.get("usage") or {}
                latency = (time.perf_counter() - t0) * 1000.0
                result = CompletionResult(text=text, provider=self.name, model=data.get("model") or self.model,
                                          source=self.source, latency_ms=latency, attempts=attempts,
                                          prompt_tokens=usage.get("prompt_tokens"),
                                          completion_tokens=usage.get("completion_tokens"),
                                          total_tokens=usage.get("total_tokens"),
                                          finish_reason=choice.get("finish_reason"), request_id=data.get("id"),
                                          rate_limit=last_rl)
                self.tracker.record(provider=self.name, model=result.model, source=self.source, purpose=purpose,
                                    ok=True, latency_ms=latency, attempts=attempts,
                                    prompt_tokens=result.prompt_tokens, completion_tokens=result.completion_tokens,
                                    total_tokens=result.total_tokens, rate_limit=last_rl)
                return result
            except ProviderError as e:
                # Some models reject JSON mode: retry once without it (does not count as a retry).
                if e.kind == "bad_request" and json_mode and not json_mode_dropped and "response_format" in payload:
                    payload.pop("response_format")
                    json_mode_dropped = True
                    attempts -= 1
                    continue
                retryable = e.kind in RETRYABLE or (e.kind == "invalid_response" and attempts == 1)
                if not retryable or attempts > self.max_retries:
                    latency = (time.perf_counter() - t0) * 1000.0
                    self.tracker.record(provider=self.name, model=self.model, source=self.source, purpose=purpose,
                                        ok=False, latency_ms=latency, attempts=attempts, error_kind=e.kind,
                                        error=str(e), rate_limit=last_rl)
                    raise
                if e.kind == "rate_limit" and e.retry_after is not None:
                    delay = min(MAX_BACKOFF_S, max(0.0, e.retry_after))
                else:
                    delay = min(MAX_BACKOFF_S, 0.5 * (2 ** (attempts - 1)))
                self.sleep(delay)

    def list_models(self) -> list[str]:
        if not self.configured:
            raise ProviderError("not_configured", f"{self.name} API key is not configured")
        data, _ = self._request("GET", "/models", None)
        return sorted(m.get("id") for m in data.get("data", []) if isinstance(m, dict) and m.get("id"))

    def health(self) -> dict[str, Any]:
        out: dict[str, Any] = {"provider": self.name, "model": self.model, "base_url": self.base_url,
                               "configured": self.configured, "key": self._key.masked(), "source": self.source}
        if not self.configured:
            return {**out, "status": "not_configured", "detail": "Set the API key in .env to enable this provider."}
        t0 = time.perf_counter()
        try:
            models = self.list_models()
        except ProviderError as e:
            status = {"auth": "auth_failed", "timeout": "unreachable", "unavailable": "unreachable",
                      "rate_limit": "rate_limited"}.get(e.kind, "error")
            return {**out, "status": status, "detail": str(e), "latency_ms": round((time.perf_counter() - t0) * 1000, 1)}
        available = self.model in models
        return {**out, "status": "ok" if available else "model_unavailable",
                "detail": ("model available" if available else f"model '{self.model}' is not in the provider's model list"),
                "models": models, "latency_ms": round((time.perf_counter() - t0) * 1000, 1)}


class GroqProvider(OpenAICompatibleProvider):
    name = "groq"
    source = "groq"
    DEFAULT_BASE_URL = "https://api.groq.com/openai/v1"


class OllamaProvider:
    """Local Ollama /api/chat provider (no key)."""

    name = "ollama"
    source = "ollama"

    def __init__(self, *, model: str = "llama3", base_url: str = "http://localhost:11434", timeout_s: float = 60.0,
                 max_retries: int = 1, transport: Transport | None = None, tracker: UsageTracker | None = None,
                 sleep: Callable[[float], None] = time.sleep, source_label: str | None = None) -> None:
        self.model, self.base_url = model, base_url.rstrip("/")
        self.timeout_s, self.max_retries = float(timeout_s), max(0, int(max_retries))
        self.transport = transport or urllib_transport
        self.tracker = tracker or TRACKER
        self.sleep = sleep
        if source_label:
            self.source = source_label

    def _call(self, method: str, path: str, payload: dict[str, Any] | None) -> dict[str, Any]:
        body = json.dumps(payload).encode() if payload is not None else None
        status, headers, data = self.transport(method, self.base_url + path, {"Content-Type": "application/json"},
                                               body, self.timeout_s)
        if status >= 300:
            raise _classify_status(status, data or b"", {k.lower(): v for k, v in (headers or {}).items()})
        try:
            return json.loads((data or b"").decode("utf-8"))
        except ValueError as e:
            raise ProviderError("invalid_response", "Ollama returned invalid JSON") from e

    def complete(self, messages: list[dict[str, str]], *, temperature: float = 0.2, max_tokens: int = 1024,
                 json_mode: bool = False, purpose: str = "chat") -> CompletionResult:
        payload: dict[str, Any] = {"model": self.model, "messages": messages, "stream": False,
                                   "options": {"temperature": temperature, "num_predict": max_tokens}}
        if json_mode:
            payload["format"] = "json"
        attempts, t0 = 0, time.perf_counter()
        while True:
            attempts += 1
            try:
                data = self._call("POST", "/api/chat", payload)
                text = (data.get("message") or {}).get("content")
                if not isinstance(text, str) or not text.strip():
                    raise ProviderError("invalid_response", "Ollama returned empty content")
                latency = (time.perf_counter() - t0) * 1000.0
                pt, ct = data.get("prompt_eval_count"), data.get("eval_count")
                res = CompletionResult(text=text, provider=self.name, model=self.model, source=self.source,
                                       latency_ms=latency, attempts=attempts, prompt_tokens=pt, completion_tokens=ct,
                                       total_tokens=(pt or 0) + (ct or 0) if (pt or ct) else None,
                                       finish_reason=data.get("done_reason"))
                self.tracker.record(provider=self.name, model=self.model, source=self.source, purpose=purpose, ok=True,
                                    latency_ms=latency, attempts=attempts, prompt_tokens=pt, completion_tokens=ct,
                                    total_tokens=res.total_tokens)
                return res
            except ProviderError as e:
                if e.kind not in RETRYABLE or attempts > self.max_retries:
                    self.tracker.record(provider=self.name, model=self.model, source=self.source, purpose=purpose,
                                        ok=False, latency_ms=(time.perf_counter() - t0) * 1000.0, attempts=attempts,
                                        error_kind=e.kind, error=str(e))
                    raise
                self.sleep(min(MAX_BACKOFF_S, 0.5 * (2 ** (attempts - 1))))

    def list_models(self) -> list[str]:
        data = self._call("GET", "/api/tags", None)
        return sorted(m.get("name") for m in data.get("models", []) if m.get("name"))

    def health(self) -> dict[str, Any]:
        out = {"provider": self.name, "model": self.model, "base_url": self.base_url, "configured": True,
               "key": "(no key needed)", "source": self.source}
        try:
            models = self.list_models()
        except ProviderError as e:
            return {**out, "status": "unreachable", "detail": str(e)}
        ok = any(m == self.model or m.split(":")[0] == self.model for m in models)
        return {**out, "status": "ok" if ok else "model_unavailable", "models": models,
                "detail": "model available" if ok else f"model '{self.model}' not pulled locally"}
