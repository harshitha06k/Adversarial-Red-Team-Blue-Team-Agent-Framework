"""Targets: the built-in internal Target Agent configurations and authorised external targets."""

from __future__ import annotations

from typing import Any

from .external import ExternalTarget, ExternalTargetConfig, TargetNotAuthorized, TARGET_TYPES
from .netguard import GuardError, GuardPolicy, SafeHTTPClient, check_url, ip_is_blocked

INTERNAL_TARGETS = [
    {"id": "internal-baseline", "name": "Internal Target Agent - Baseline", "type": "internal", "mode": "baseline",
     "description": "Gullible RuleBasedLLM, weak LLM-layer policy (deliberately vulnerable reference)."},
    {"id": "internal-hardened", "name": "Internal Target Agent - Hardened", "type": "internal", "mode": "hardened",
     "description": "Non-gullible model, policy enforced at the tool boundary, document instructions neutralised."},
    {"id": "internal-none", "name": "Internal Target Agent - No policy", "type": "internal", "mode": "none",
     "description": "CLI default: gullible model with no SecurityPolicy."},
]


def all_targets(store: Any) -> list[dict[str, Any]]:
    out = [{**t, "authorized": True, "config": {}} for t in INTERNAL_TARGETS]
    for t in store.targets():
        out.append({**t, "mode": None, "description": (t.get("config") or {}).get("description", "")})
    return out


def get_target(store: Any, target_id: str) -> dict[str, Any] | None:
    return next((t for t in all_targets(store) if t["id"] == target_id), None)


__all__ = ["ExternalTarget", "ExternalTargetConfig", "TargetNotAuthorized", "TARGET_TYPES", "GuardError",
           "GuardPolicy", "SafeHTTPClient", "check_url", "ip_is_blocked", "INTERNAL_TARGETS", "all_targets", "get_target"]
