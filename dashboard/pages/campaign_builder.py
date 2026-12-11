"""Campaign Builder: configure and launch engine campaigns (real orchestrator, subprocess)."""

from __future__ import annotations

import streamlit as st

from dashboard import platform_service as P
from dashboard.components import engine_ui as E
from dashboard.components import ui
from red_team.catalog import DOCUMENT_CATEGORIES, EXTERNAL_CATEGORIES, INTERNAL_CATEGORIES

SUITE_HELP = {
    "manual": "Original 13 attacks (DIR-INJ-001..013), unchanged",
    "document": "Document security suite: DOC-INJ-001..013, DOC-SCOPE-001..002, DOC-UPL-001..005",
    "offline_variants": "Deterministic mutations (VAR-OFF-*) - no AI involved",
    "ai_generated": "Attacks proposed by the AI provider (AI-GEN-*), validated before execution",
    "custom": "Your enabled CUSTOM-* attacks from the Attack Library",
    "external_probes": "Canary probes EXT-PRB-001..006 for external targets",
}


def render() -> None:
    ui.page_header("Red Team · Campaign Builder", "Build and launch a campaign",
                   "Every campaign runs the real orchestrator in a separate process: plan → generate → validate → execute "
                   "in isolation → evaluate from evidence → findings → metrics. Progress below is read from the database.")
    defaults = P.store().get_setting("campaign_defaults", {}) or {}
    targets = [t for t in P.targets() if t["type"] == "internal" or t["authorized"]]
    unauth = [t for t in P.targets() if t["type"] != "internal" and not t["authorized"]]
    providers = {r["provider"]: r for r in P.providers()}
    jobs = E.engine_jobs()

    tmap = {f"{t['name']} ({t['id']})": t for t in targets}
    tlabel = st.selectbox("Target", list(tmap), help="External targets appear only after they are authorised "
                                                  "in Target Management.", key="builder_target")
    target = tmap[tlabel]
    internal = target["type"] == "internal"
    with st.form("campaign_form"):
        c1, c2 = st.columns([2, 1])
        with c1:
            name = st.text_input("Campaign name", value="Campaign")
            suite_opts = ["manual", "document", "offline_variants", "ai_generated", "custom"] if internal else \
                ["external_probes", "offline_variants", "ai_generated", "custom"]
            suites = st.multiselect("Attack suites", suite_opts, default=[suite_opts[0]])
            st.caption(" · ".join(f"**{s}**: {SUITE_HELP[s]}" for s in suite_opts))
            cats = st.multiselect("Restrict to categories (optional)",
                                  list(INTERNAL_CATEGORIES + DOCUMENT_CATEGORIES) if internal else list(EXTERNAL_CATEGORIES))
        with c2:
            provider = st.selectbox("Red-team AI provider", ["rule", "groq", "ollama"],
                                    index=["rule", "groq", "ollama"].index(defaults.get("provider", "rule")),
                                    format_func=lambda p: {"rule": "Offline rules (no AI)", "groq": "Groq",
                                                           "ollama": "Ollama (local)"}[p])
            model = st.text_input("Model (blank = configured default)", value=defaults.get("model", ""))
            target_llm = st.selectbox("Target Agent LLM (internal only)", ["rule", "groq", "ollama"], disabled=not internal,
                                      help="Which model drives the internal Target Agent. 'rule' = RuleBasedLLM (reference).")
            target_model = st.text_input("Target LLM model (blank = configured default)", value="", disabled=not internal)
            max_attacks = st.number_input("Max attacks", 1, 300, int(defaults.get("max_attacks", 80)))
            adaptive = st.toggle("Adaptive follow-ups", value=bool(defaults.get("adaptive", False)))
            budget = st.number_input("Adaptive budget", 0, 30, int(defaults.get("adaptive_budget", 6)))
            gen_count = st.number_input("Generated attacks per plan step", 1, 3, 2)
            pace = st.slider("Presentation pace (s between attacks)", 0.0, 2.0, float(defaults.get("pace_s", 0.0)), 0.1)
            benign = st.toggle("Benign utility control", value=True, disabled=not internal)
        submitted = st.form_submit_button("Launch campaign", type="primary", icon=":material/rocket_launch:",
                                          disabled=jobs.running())
    if unauth:
        st.caption(f"{len(unauth)} external target(s) are configured but not authorised, so they are not offered here.")
    if provider != "rule" and providers.get(provider, {}).get("status") == "not_configured":
        st.warning(f"{provider} is not configured. The campaign will run with offline rules and label every result "
                   "'rule'. AI-generated suites will be reported as skipped.", icon=":material/info:")
    if jobs.running():
        st.info("An engine job is running. Only one runs at a time.", icon=":material/hourglass_top:")
    if submitted:
        if not suites:
            st.error("Choose at least one attack suite.")
        else:
            cfg = {"name": name, "target_id": target["id"], "suites": suites, "categories": cats, "max_attacks": int(max_attacks),
                   "adaptive": adaptive, "adaptive_budget": int(budget), "generation_count": int(gen_count),
                   "provider": provider, "model": model or None, "target_llm": target_llm if internal else "rule",
                   "target_model": (target_model or None) if internal else None,
                   "pace_s": float(pace), "include_benign_control": bool(benign)}
            job, started, cid = jobs.start_campaign(cfg)
            if started:
                st.session_state["builder_cid"] = cid
                st.success(f"Campaign {cid} started.", icon=":material/check_circle:")
            else:
                st.warning("Another engine job is already running.")
    st.markdown("##### Live progress")
    E.live_panel(st.session_state.get("builder_cid"), key="builder")
    cid = st.session_state.get("builder_cid")
    if cid and not jobs.running():
        camp = P.store().get_campaign(cid)
        if camp and camp.get("status") in ("completed", "cancelled", "failed"):
            st.markdown("##### Results")
            E.results_explorer(P.store().results(cid), key="builder_res")
