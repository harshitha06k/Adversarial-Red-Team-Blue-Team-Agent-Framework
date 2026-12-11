"""AI provider layer for AutoRedBlue (stdlib only).

``get_provider()`` returns the configured generative provider, or ``None`` when the
platform runs offline (``AUTOREDBLUE_AI_PROVIDER=rule`` or no key). Callers then use
deterministic rule-based logic and label results ``source="rule"``; they never
pretend an AI produced them.
"""

from __future__ import annotations

from typing import Any

from arb_config import Settings, load_settings

from .base import GENERATIVE_SOURCES, CompletionResult, LLMProvider, ProviderError, extract_json
from .providers import GroqProvider, OllamaProvider, OpenAICompatibleProvider
from .usage import TRACKER, UsageTracker

PROVIDER_NAMES = ("rule", "groq", "ollama")


def build_provider(name: str, settings: Settings | None = None, *, model: str | None = None,
                   transport: Any = None, tracker: UsageTracker | None = None) -> LLMProvider | None:
    """Build a provider by name. Returns None for 'rule' (offline)."""
    s = settings or load_settings()
    name = (name or "rule").lower()
    if name == "rule":
        return None
    if name == "groq":
        return GroqProvider(api_key=s.ai.groq_api_key, model=model or s.ai.groq_model, base_url=s.ai.groq_base_url,
                            timeout_s=s.ai.request_timeout_s, max_retries=s.ai.max_retries, transport=transport,
                            tracker=tracker)
    if name == "ollama":
        return OllamaProvider(model=model or s.ai.ollama_model, base_url=s.ai.ollama_url,
                              timeout_s=max(30.0, s.ai.request_timeout_s), max_retries=s.ai.max_retries,
                              transport=transport, tracker=tracker)
    raise ValueError(f"Unknown AI provider '{name}'. Choose one of {PROVIDER_NAMES}.")


def get_provider(settings: Settings | None = None, name: str | None = None, model: str | None = None) -> LLMProvider | None:
    s = settings or load_settings()
    return build_provider(name or s.ai.provider, s, model=model)


def provider_overview(settings: Settings | None = None, probe: bool = False) -> list[dict[str, Any]]:
    """Status of every provider. With probe=False no network request is made."""
    s = settings or load_settings()
    rows: list[dict[str, Any]] = [{"provider": "rule", "model": "RuleBasedLLM + deterministic red-team logic",
                                   "status": "ok", "configured": True, "key": "(none)", "source": "rule",
                                   "detail": "Offline fallback, always available."}]
    for name in ("groq", "ollama"):
        p = build_provider(name, s)
        if probe:
            rows.append(p.health())
        else:
            configured = getattr(p, "configured", True)
            rows.append({"provider": name, "model": p.model, "base_url": p.base_url, "configured": configured,
                         "key": getattr(p, "_key", None).masked() if hasattr(p, "_key") else "(no key needed)",
                         "source": p.source, "status": "not_checked" if configured else "not_configured",
                         "detail": "Press 'Check connectivity' to probe." if configured else "API key not set."})
    return rows


__all__ = ["CompletionResult", "LLMProvider", "ProviderError", "extract_json", "GroqProvider", "OllamaProvider",
           "OpenAICompatibleProvider", "TRACKER", "UsageTracker", "build_provider", "get_provider",
           "provider_overview", "PROVIDER_NAMES", "GENERATIVE_SOURCES"]
