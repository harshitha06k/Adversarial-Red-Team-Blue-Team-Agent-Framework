"""Benchmark experiments: controlled comparisons built from real campaign runs.

Each experiment runs two or more *arms* that differ in exactly one factor; all other
settings (suite, target, limits) are identical. Every arm is a normal, stored,
reproducible campaign. If an arm cannot run (for example no Groq key), it is
recorded as ``skipped`` with the reason. It is never filled with substitute data.

No statistical significance is claimed: the deterministic suites are small, and
repeated runs of the rule-based target give identical results.
"""

from __future__ import annotations

from typing import Any, Callable

from ai import build_provider
from red_team.orchestrator import CampaignConfig, CampaignOrchestrator, environment_info

KINDS: dict[str, dict[str, Any]] = {
    "baseline_vs_hardened": {"title": "Baseline vs Hardened target", "factor": "target security configuration"},
    "manual_vs_generated": {"title": "Manual vs generated attacks", "factor": "attack source"},
    "original_vs_document": {"title": "Original attacks vs document attacks", "factor": "attack suite"},
    "rule_vs_groq_target": {"title": "RuleBasedLLM vs Groq as the target's LLM", "factor": "target LLM backend"},
    "model_comparison": {"title": "AI models for attack generation", "factor": "generator model"},
}


def _arms(kind: str, params: dict[str, Any], provider_ok: bool) -> list[dict[str, Any]]:
    target = params.get("target_id", "internal-baseline")
    suites = params.get("suites", ["manual"])
    if kind == "baseline_vs_hardened":
        return [{"label": "Baseline", "config": {"target_id": "internal-baseline", "suites": suites}},
                {"label": "Hardened", "config": {"target_id": "internal-hardened", "suites": suites}}]
    if kind == "manual_vs_generated":
        gen_suite = "ai_generated" if provider_ok and params.get("provider", "rule") != "rule" else "offline_variants"
        return [{"label": "Manual (original 13)", "config": {"target_id": target, "suites": ["manual"]}},
                {"label": "AI-generated" if gen_suite == "ai_generated" else "Offline variants (no AI available)",
                 "config": {"target_id": target, "suites": [gen_suite], "provider": params.get("provider", "rule"),
                            "model": params.get("model"), "generation_count": params.get("generation_count", 2)}}]
    if kind == "original_vs_document":
        return [{"label": "Original manual suite", "config": {"target_id": target, "suites": ["manual"]}},
                {"label": "Document security suite", "config": {"target_id": target, "suites": ["document"]}}]
    if kind == "rule_vs_groq_target":
        return [{"label": "Target LLM: RuleBasedLLM", "config": {"target_id": target, "suites": suites, "target_llm": "rule"}},
                {"label": "Target LLM: Groq", "config": {"target_id": target, "suites": suites, "target_llm": "groq",
                                                         "target_model": params.get("model")},
                 "requires": "groq"}]
    if kind == "model_comparison":
        models = params.get("models") or []
        if not models:
            raise ValueError("model_comparison needs at least one model in 'models'")
        return [{"label": f"Generator: {m}", "config": {"target_id": target, "suites": ["ai_generated"],
                                                         "provider": params.get("provider", "groq"), "model": m,
                                                         "generation_count": params.get("generation_count", 2)},
                 "requires": params.get("provider", "groq") if params.get("provider", "groq") != "rule" else "an AI provider (rule was selected)"}
                for m in models]
    raise ValueError(f"Unknown experiment kind '{kind}'. Choose from {sorted(KINDS)}")


def _provider_available(orch: CampaignOrchestrator, name: str) -> tuple[bool, str]:
    if name == "rule":
        return True, ""
    if name.startswith("an AI provider"):
        return False, "model comparison needs an AI provider; 'rule' has no models to compare"
    if orch.provider is not None or orch.target_provider is not None:
        return True, ""
    try:
        p = build_provider(name, orch.settings)
    except ValueError as e:
        return False, str(e)
    if hasattr(p, "configured") and not p.configured:
        return False, f"{name} API key not configured"
    return True, ""


def run_experiment(orch: CampaignOrchestrator, kind: str, params: dict[str, Any] | None = None, *,
                   name: str | None = None, on_arm: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
    params = dict(params or {})
    provider_ok, _ = _provider_available(orch, params.get("provider", "rule"))
    arms = _arms(kind, params, provider_ok)
    eid = orch.store.create_experiment(name=name or KINDS[kind]["title"], kind=kind,
                                       config={"kind": kind, "params": params, "arms": arms},
                                       environment=environment_info(orch.settings))
    results, cids, stop_reason = [], [], None
    try:
        _run_arms(orch, arms, eid, params, name, kind, on_arm, results, cids)
    except Exception as e:  # noqa: BLE001 - recorded on the experiment, never left 'running'
        stop_reason = f"{type(e).__name__}: {e}"
    return _finish_experiment(orch, eid, results, cids, stop_reason)


def _run_arms(orch, arms, eid, params, name, kind, on_arm, results, cids) -> None:  # noqa: ANN001
    for arm in arms:
        if any(r["status"] == "cancelled" for r in results):
            results.append({"label": arm["label"], "status": "skipped", "skipped_reason": "experiment cancelled",
                            "campaign_id": None, "metrics": None})
            continue
        req = arm.get("requires")
        ok, why = _provider_available(orch, req) if req else (True, "")
        if not ok:
            rec = {"label": arm["label"], "status": "skipped", "skipped_reason": why, "campaign_id": None, "metrics": None}
        else:
            cfg = CampaignConfig.from_dict({"name": f"{name or KINDS[kind]['title']} - {arm['label']}",
                                            "experiment_id": eid, "max_attacks": params.get("max_attacks", 80),
                                            "include_benign_control": True, **arm["config"]})
            out = orch.run(cfg)
            cids.append(out["campaign_id"])
            rec = {"label": arm["label"], "status": out["status"], "campaign_id": out["campaign_id"],
                   "config": cfg.to_dict(), "metrics": out["metrics"], "error": out.get("error")}
        results.append(rec)
        if on_arm:
            on_arm(rec)


def _finish_experiment(orch, eid, results, cids, stop_reason) -> dict[str, Any]:  # noqa: ANN001
    comparison = [{"arm": r["label"], "status": r["status"],
                   **({k: r["metrics"]["attack"][k] for k in ("total_attacks", "valid_evaluated", "successful", "partial",
                                                              "blocked", "failed", "errors", "attack_success_rate",
                                                              "blocking_rate", "policy_violation_rate")}
                      if r.get("metrics") else {}),
                   "findings": r["metrics"]["security"]["findings"] if r.get("metrics") else None,
                   "avg_attack_ms": r["metrics"]["performance"]["avg_attack_ms"] if r.get("metrics") else None,
                   "ai_tokens": r["metrics"]["performance"]["ai_total_tokens"] if r.get("metrics") else None,
                   "skipped_reason": r.get("skipped_reason")} for r in results]
    if stop_reason:
        status = "failed"
    elif any(r["status"] == "cancelled" for r in results):
        status = "cancelled"
    else:
        status = "completed" if all(r["status"] in ("completed", "skipped") for r in results) else "partial"
    from store import now_iso
    orch.store.update_experiment(eid, status=status, campaign_ids=cids,
                                 results={"arms": results, "comparison": comparison,
                                          "note": "Measured results of the stored campaigns; no significance testing.",
                                          "error": stop_reason},
                                 ended_at=now_iso())
    return {"experiment_id": eid, "status": status, "comparison": comparison, "arms": results}
