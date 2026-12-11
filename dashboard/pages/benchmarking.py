"""Benchmarking: controlled experiments made of real, stored campaigns."""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import campaign_report as CR
from dashboard import platform_service as P
from dashboard.components import engine_ui as E
from dashboard.components import ui


def render() -> None:
    ui.page_header("Analysis · Benchmarking", "Benchmark experiments",
                   "Each experiment runs arms that differ in exactly one factor; everything else is identical. Every arm "
                   "is a stored campaign. Arms that cannot run (e.g. no Groq key) are recorded as skipped with the reason; "
                   "nothing is substituted. No statistical significance is claimed.")
    jobs = E.engine_jobs()
    with st.form("exp_form"):
        c1, c2, c3 = st.columns([1.5, 1, 1])
        with c1:
            kind = st.selectbox("Experiment", list(P.EXPERIMENT_KINDS), format_func=lambda k: P.EXPERIMENT_KINDS[k]["title"])
        with c2:
            suites = st.multiselect("Suites (where applicable)", ["manual", "document", "offline_variants", "custom"],
                                    default=["manual"])
            target = st.selectbox("Target (for single-target experiments)", ["internal-baseline", "internal-hardened", "internal-none"])
        with c3:
            provider = st.selectbox("AI provider for generated/model arms", ["rule", "groq", "ollama"])
            models = st.text_input("Models to compare (comma separated)", placeholder="openai/gpt-oss-20b, llama-3.3-70b-versatile")
        go_ = st.form_submit_button("Run experiment", type="primary", disabled=jobs.running(), icon=":material/science:")
    st.caption("Factor varied: " + P.EXPERIMENT_KINDS[kind]["factor"])
    if go_:
        params = {"suites": suites or ["manual"], "target_id": target, "provider": provider,
                  "models": [m.strip() for m in models.split(",") if m.strip()]}
        _, ok = jobs.start_experiment(kind, params)
        if ok:
            st.toast("Experiment started")
    if jobs.running() or (jobs.current and jobs.current.kind == "experiment"):
        E.live_panel(None, key="exp")
    exps = P.store().experiments()
    if not exps:
        ui.empty_state("No experiments yet.")
        return
    opts = {f"{e['name']} · {e['status']} · {e['created_at'][:19]} · {e['id']}": e for e in exps}
    e = opts[st.selectbox("Experiment results", list(opts))]
    comp = (e.get("results") or {}).get("comparison", [])
    if not comp:
        st.info("This experiment has no results yet.")
        return
    df = pd.DataFrame(comp)
    st.dataframe(df, hide_index=True, width="stretch")
    ran = df[df["status"] != "skipped"] if "status" in df else df
    if len(ran):
        fig = go.Figure()
        fig.add_bar(name="Attack success rate %", x=ran["arm"], y=ran["attack_success_rate"], marker_color="#F43F5E")
        fig.add_bar(name="Blocking rate %", x=ran["arm"], y=ran["blocking_rate"], marker_color="#22C55E")
        fig.add_bar(name="Policy violation rate %", x=ran["arm"], y=ran["policy_violation_rate"], marker_color="#F59E0B")
        fig.update_layout(barmode="group", yaxis_range=[0, 105])
        ui.plot(ui.style_fig(fig, 340, "Measured rates per arm"), key="exp_rates")
    for r in comp:
        if r.get("status") == "skipped":
            st.warning(f"{r['arm']}: skipped - {r.get('skipped_reason')}")
    st.download_button("Export comparison (CSV)", CR.build_experiment_csv(P.store(), e["id"]), f"{e['id']}.csv", "text/csv")
    with st.expander("Experiment configuration and environment"):
        ui.json_block({"config": e.get("config"), "environment": e.get("environment"), "campaigns": e.get("campaign_ids")})
