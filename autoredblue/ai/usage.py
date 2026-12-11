"""Thread-safe tracking of AI requests: counts, tokens, latency, errors, rate limits.

Prompts and responses are never recorded here, only sizes and metadata. Sinks (for
example the SQLite store) receive one record per request.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import threading
from typing import Any, Callable


@dataclass
class _Stats:
    requests: int = 0
    successes: int = 0
    errors: int = 0
    errors_by_kind: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    last_error: str | None = None
    last_rate_limit: dict[str, Any] = field(default_factory=dict)
    last_at: str | None = None


class UsageTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stats: dict[tuple[str, str, str], _Stats] = defaultdict(_Stats)
        self._sinks: list[Callable[[dict[str, Any]], None]] = []
        self.context: dict[str, Any] = {}

    def add_sink(self, fn: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            if fn not in self._sinks:
                self._sinks.append(fn)

    def remove_sink(self, fn: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            if fn in self._sinks:
                self._sinks.remove(fn)

    def record(self, *, provider: str, model: str, source: str, purpose: str, ok: bool, latency_ms: float,
               attempts: int = 1, error_kind: str | None = None, error: str | None = None,
               prompt_tokens: int | None = None, completion_tokens: int | None = None,
               total_tokens: int | None = None, rate_limit: dict[str, Any] | None = None) -> dict[str, Any]:
        rec = {"at": datetime.now(timezone.utc).isoformat(), "provider": provider, "model": model, "source": source,
               "purpose": purpose, "ok": ok, "latency_ms": round(latency_ms, 2), "attempts": attempts,
               "error_kind": error_kind, "error": (error or "")[:300] or None,
               "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "total_tokens": total_tokens,
               "campaign_id": self.context.get("campaign_id")}
        with self._lock:
            s = self._stats[(provider, model, source)]
            s.requests += 1
            s.last_at = rec["at"]
            if ok:
                s.successes += 1
            else:
                s.errors += 1
                s.errors_by_kind[error_kind or "unknown"] += 1
                s.last_error = rec["error"]
            s.prompt_tokens += prompt_tokens or 0
            s.completion_tokens += completion_tokens or 0
            s.total_tokens += total_tokens or ((prompt_tokens or 0) + (completion_tokens or 0))
            s.latencies_ms.append(latency_ms)
            if rate_limit:
                s.last_rate_limit = dict(rate_limit)
            sinks = list(self._sinks)
        for fn in sinks:
            try:
                fn(rec)
            except Exception:
                pass
        return rec

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            out = []
            for (provider, model, source), s in self._stats.items():
                lat = s.latencies_ms
                out.append({"provider": provider, "model": model, "source": source, "requests": s.requests,
                            "successes": s.successes, "errors": s.errors, "errors_by_kind": dict(s.errors_by_kind),
                            "prompt_tokens": s.prompt_tokens, "completion_tokens": s.completion_tokens,
                            "total_tokens": s.total_tokens,
                            "avg_latency_ms": round(sum(lat) / len(lat), 2) if lat else None,
                            "max_latency_ms": round(max(lat), 2) if lat else None,
                            "last_error": s.last_error, "last_rate_limit": s.last_rate_limit, "last_at": s.last_at})
            return out

    def reset(self) -> None:
        with self._lock:
            self._stats.clear()


TRACKER = UsageTracker()
