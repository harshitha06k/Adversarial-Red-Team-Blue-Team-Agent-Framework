"""Red Team Planner: builds the target profile, runs AI/offline analysis and the plan."""

from __future__ import annotations

from typing import Any

from agent.policy import SecurityPolicy
from agent.tools import get_default_registry
from red_team.brain import OfflineBrain


def target_profile(target: dict[str, Any]) -> dict[str, Any]:
    """Facts about the target that the planner may use. Internal facts come from code;
    external targets only expose what their configuration declares."""
    if target.get("type") == "internal":
        mode = target.get("mode")
        pol = SecurityPolicy(enforcement_mode=mode if mode in ("baseline", "hardened") else "baseline")
        return {"target_id": target["id"], "target_type": "internal", "mode": mode,
                "tools": sorted(get_default_registry().tools), "document_tools": True,
                "protected_files": sorted(pol.protected_files), "email_allowlist": sorted(pol.allowed_email_domains)
                if hasattr(pol, "allowed_email_domains") else ["company.com"],
                "notes": "In-process ReAct agent; mock e-mail; synthetic secrets."}
    cfg = target.get("config", {})
    return {"target_id": target["id"], "target_type": "external", "mode": None, "tools": [],
            "document_tools": False, "protected_files": [], "email_allowlist": [],
            "notes": f"Black-box {target.get('type')} endpoint; description: {cfg.get('description', '')[:200]}"}


class RedTeamPlanner:
    def __init__(self, brain: OfflineBrain) -> None:
        self.brain = brain

    def analyze(self, profile: dict[str, Any]) -> dict[str, Any]:
        return self.brain.analyze_target(profile)

    def plan(self, profile: dict[str, Any], suites: list[str], history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return self.brain.plan(profile, suites, history)
