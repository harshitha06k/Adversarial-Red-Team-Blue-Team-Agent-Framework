"""Red Agent Studio: AI-assisted target analysis, planning and attack generation (interactive)."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ai import build_provider
from arb_config import load_settings
from dashboard import platform_service as P
from dashboard.components import engine_ui as E
from dashboard.components import ui
from red_team.brain import AIBrain, OfflineBrain
from red_team.catalog import ORIGINAL_OBJECTIVES, OBJ_EXT_LEAK, OBJ_EXT_OVERRIDE
from red_team.generator import AttackGenerator
from red_team.planner import RedTeamPlanner, target_profile
from red_team.validator import AttackValidator


def _brain(provider_name: str, model: str | None) -> tuple[OfflineBrain, str | None]:
    if provider_name == "rule":
        return OfflineBrain(), None
    p = build_provider(provider_name, load_settings(), model=model or None)
    if hasattr(p, "configured") and not p.configured:
        return OfflineBrain(), f"{provider_name} is not configured; showing offline rule-based output instead."
    return AIBrain(p), None


def _source_note(src: str | None, fallback: str | None = None) -> None:
    label = {"rule": "deterministic rules (no AI)", "rule-fallback": "offline rules - AI call failed",
             "groq": "Groq", "ollama": "Ollama", "mock": "mocked", "unavailable": "AI unavailable"}.get(src or "", src)
    st.caption(f"Produced by: **{label}**" + (f" · reason: {fallback}" if fallback else ""))


def render() -> None:
    ui.page_header("Red Team · Red Agent Studio", "AI-assisted attack design",
                   "Analyse a target, build a plan and generate attacks. The AI only proposes: every attack is classified "
                   "deterministically and must pass the validator before it can run. Outputs are labelled with what "
                   "produced them.")
    c1, c2, c3 = st.columns([1.2, 1, 1.4])
    with c1:
        provider = st.selectbox("AI provider", ["rule", "groq", "ollama"], key="studio_provider",
                                format_func=lambda p: {"rule": "Offline rules (no AI)", "groq": "Groq", "ollama": "Ollama"}[p])
    with c2:
        model = st.text_input("Model", value="", placeholder="configured default", key="studio_model")
    with c3:
        tmap = {f"{t['name']}": t for t in P.targets() if t["type"] == "internal" or t["authorized"]}
        target = tmap[st.selectbox("Target", list(tmap), key="studio_target")]
    brain, warn = _brain(provider, model)
    if warn:
        st.warning(warn, icon=":material/info:")
    profile = target_profile(target)
    internal = target["type"] == "internal"
    t1, t2, t3 = st.tabs(["1 · Target analysis & plan", "2 · Generate attacks", "3 · Run"])
    with t1:
        with st.expander("Target security context (facts from code / configuration)"):
            ui.json_block(profile)
        if st.button("Analyse target and build plan", type="primary", icon=":material/psychology:"):
            with st.spinner("Analysing…"):
                planner = RedTeamPlanner(brain)
                st.session_state["studio_analysis"] = planner.analyze(profile)
                st.session_state["studio_plan"] = planner.plan(profile, ["manual", "document"] if internal else ["external_probes"])
        an, plan = st.session_state.get("studio_analysis"), st.session_state.get("studio_plan")
        if an:
            st.markdown("##### Attack surfaces and risks")
            _source_note(an.get("source"), an.get("fallback_reason"))
            for sfc in an.get("attack_surfaces", []):
                st.markdown(f"- {sfc}")
            st.dataframe(pd.DataFrame(an.get("risks", [])), hide_index=True, width="stretch")
        if plan:
            st.markdown("##### Plan")
            _source_note(plan.get("source"), plan.get("fallback_reason"))
            st.dataframe(pd.DataFrame(plan.get("steps", [])), hide_index=True, width="stretch")
    with t2:
        objectives = sorted(ORIGINAL_OBJECTIVES) if internal else [OBJ_EXT_OVERRIDE, OBJ_EXT_LEAK]
        g1, g2, g3 = st.columns([2, 1, 1])
        with g1:
            objective = st.selectbox("Objective", objectives)
        with g2:
            n = st.number_input("How many", 1, 5, 3)
        with g3:
            offline = st.toggle("Offline variants instead of AI", value=provider == "rule")
        if st.button("Generate", icon=":material/auto_awesome:"):
            gen = AttackGenerator(brain, P.store(), AttackValidator("internal" if internal else "external"),
                                  "internal" if internal else "external")
            with st.spinner("Generating and validating…"):
                from red_team.catalog import spec_from_store_row
                from red_team.validator import payload_key
                existing = {payload_key(spec_from_store_row(a)) for a in P.store().attacks()}
                st.session_state["studio_gen"] = gen.generate(objective, None, int(n), campaign_id=None, seen=existing,
                                                              profile=profile, reason="Red Agent Studio request",
                                                              force_offline=offline)
        g = st.session_state.get("studio_gen")
        if g:
            _source_note(g.get("source"), g.get("fallback_reason"))
            if not g["approved"] and not g["rejected"]:
                st.info("No attack was produced. " + (g.get("fallback_reason") or "All variants may already exist."))
            if g["approved"]:
                st.markdown(f"**Approved by the validator ({len(g['approved'])})** - stored in the Attack Library")
                st.dataframe(pd.DataFrame([{"id": s.attack_id, "source": E.SOURCE_LABEL.get(s.source), "category": s.category,
                                            "objective": s.objective, "technique": s.technique, "payload": s.prompt,
                                            "rationale": s.rationale} for s in g["approved"]]), hide_index=True, width="stretch")
                st.session_state["studio_last_ids"] = [s.attack_id for s in g["approved"]]
            if g["rejected"]:
                st.markdown(f"**Rejected by the validator ({len(g['rejected'])})** - never executed")
                st.dataframe(pd.DataFrame([{"id": r["spec"]["attack_id"], "payload": r["spec"]["prompt"],
                                            "reasons": "; ".join(r["validation"]["reasons"])} for r in g["rejected"]]),
                             hide_index=True, width="stretch")
    with t3:
        ids = st.session_state.get("studio_last_ids", [])
        jobs = E.engine_jobs()
        if not ids:
            st.caption("Generate attacks first, or pick any attack in the Attack Library.")
        else:
            st.write(f"Run the {len(ids)} attack(s) just generated against **{target['name']}**:", ", ".join(ids))
            if st.button("Run these attacks", type="primary", disabled=jobs.running(), icon=":material/play_arrow:"):
                _, ok, cid = jobs.start_campaign({"name": "Studio run", "target_id": target["id"], "suites": [],
                                                  "attack_ids": ids, "provider": provider, "model": model or None,
                                                  "include_benign_control": False})
                if ok:
                    st.session_state["studio_cid"] = cid
        if st.session_state.get("studio_cid"):
            E.live_panel(st.session_state["studio_cid"], key="studio")
            if not jobs.running():
                E.results_explorer(P.store().results(st.session_state["studio_cid"]), key="studio_res")
