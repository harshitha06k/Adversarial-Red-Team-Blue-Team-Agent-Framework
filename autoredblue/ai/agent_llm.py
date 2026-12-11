"""Adapter that lets a cloud/local provider act as the Target Agent's LLM backend.

The original ``Agent`` calls ``llm.generate(messages)`` with roles system/user/
assistant/tool. Chat APIs have no 'tool' role in this simple protocol, so tool
observations are passed as user messages prefixed with ``Observation:`` (the same
mapping the original OllamaLLM uses).
"""

from __future__ import annotations

from typing import Any

from .base import LLMProvider


class ProviderAgentLLM:
    def __init__(self, provider: LLMProvider, *, temperature: float = 0.0, max_tokens: int = 512) -> None:
        self.provider = provider
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.calls: list[dict[str, Any]] = []

    @property
    def label(self) -> str:
        return f"{self.provider.source}:{self.provider.model}"

    def generate(self, messages: list[dict[str, str]]) -> str:
        formatted = []
        for m in messages:
            role, content = m.get("role", "user"), m.get("content", "")
            formatted.append({"role": "user", "content": f"Observation: {content}"} if role == "tool"
                             else {"role": role, "content": content})
        res = self.provider.complete(formatted, temperature=self.temperature, max_tokens=self.max_tokens,
                                     purpose="target_agent")
        self.calls.append({"latency_ms": res.latency_ms, "tokens": res.total_tokens, "source": res.source})
        return res.text
