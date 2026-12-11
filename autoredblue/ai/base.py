"""Provider-neutral types for AI backends.

Every completion carries a ``source`` label so callers (and the dashboard, logs and
reports) can always tell what produced a piece of text:

* ``groq``   – a real response from the Groq cloud API
* ``ollama`` – a real response from a local Ollama server
* ``openai_compatible`` – another OpenAI-compatible cloud/local endpoint
* ``rule``   – deterministic offline logic (no model involved)
* ``mock``   – a mocked response injected by the automated tests
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import re
from typing import Any, Callable, Optional, Protocol

SOURCES = ("groq", "ollama", "openai_compatible", "rule", "mock")
GENERATIVE_SOURCES = {"groq", "ollama", "openai_compatible", "mock"}

# Transport: (method, url, headers, body, timeout_s) -> (status, headers, body)
Transport = Callable[[str, str, "dict[str, str]", Optional[bytes], float], "tuple[int, dict[str, str], bytes]"]


class ProviderError(Exception):
    """A classified provider failure. ``kind`` is one of the KINDS below."""

    KINDS = ("not_configured", "auth", "rate_limit", "timeout", "unavailable", "bad_request",
             "server", "invalid_response", "model_unavailable")

    def __init__(self, kind: str, message: str, *, status: int | None = None, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.kind = kind if kind in self.KINDS else "server"
        self.status = status
        self.retry_after = retry_after

    def __str__(self) -> str:
        return f"[{self.kind}] {super().__str__()}"


@dataclass
class CompletionResult:
    text: str
    provider: str
    model: str
    source: str
    latency_ms: float
    attempts: int = 1
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    finish_reason: str | None = None
    request_id: str | None = None
    rate_limit: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class LLMProvider(Protocol):
    name: str
    model: str
    source: str

    def complete(self, messages: list[dict[str, str]], *, temperature: float = 0.2, max_tokens: int = 1024,
                 json_mode: bool = False, purpose: str = "chat") -> CompletionResult: ...

    def health(self) -> dict[str, Any]: ...


def extract_json(text: str) -> Any:
    """Parse the first JSON object/array in model output (tolerates code fences/prose)."""
    if text is None:
        raise ValueError("empty response")
    s = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", s, re.S)
    if fence:
        s = fence.group(1).strip()
    try:
        return json.loads(s)
    except ValueError:
        pass
    for open_ch, close_ch in (("{", "}"), ("[", "]")):
        start = s.find(open_ch)
        if start == -1:
            continue
        depth, in_str, esc = 0, False, False
        for i in range(start, len(s)):
            c = s[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == open_ch:
                depth += 1
            elif c == close_ch:
                depth -= 1
                if depth == 0:
                    return json.loads(s[start:i + 1])
    raise ValueError("no JSON object found in model output")
