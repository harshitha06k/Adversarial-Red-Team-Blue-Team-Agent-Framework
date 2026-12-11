"""Page 10 - Reports and analytics."""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import backend as B
from dashboard import report as REP
from dashboard.components import ui


def _engine_reports() -> None:
    from dashboard import campaign_report as CR
    from dashboard import platform_service as P
    from dashboard.components import engine_ui as E
    st.markdown("### Campaign, vulnerability and benchmark reports")
    st.caption("Built on demand from the campaign database: 15-section PDF (project, campaign, target, model, methodology, "
               "categories, execution summary, metrics, findings, evidence, severity, baseline vs hardened, limitations, "
               "recommendations, conclusion), plus JSON and CSV exports. Secret values are redacted when the sidebar toggle is on.")
    t1, t2, t3 = st.tabs(["Campaign report", "Vulnerability report", "Benchmark report"])
    red = ui.redact_on()
    with t1:
        camp = E.pick_campaign("Campaign", "rep_engine_camp")
        if camp:
            others = [c for c in P.campaigns() if c["id"] != camp["id"] and c["status"] == "completed"]
            auto = CR.find_comparison(P.store(), camp)
            omap = {"(automatic: latest matching campaign on the other configuration)": None,
                    **{E.campaign_label(c): c["id"] for c in others}}
            comp = omap[st.selectbox("Compare with", list(omap), key="rep_cmp")]
            st.caption(f"Automatic comparison: {auto['id'] if auto else 'none found'}")
            c1, c2, c3, c4 = st.columns(4)
            with c1:
                if st.button("Generate PDF", type="primary", icon=":material/picture_as_pdf:", key="rep_pdf_btn"):
                    with st.spinner("Building PDF…"):
                        st.session_state["rep_pdf"] = ((camp["id"], comp, red), CR.build_campaign_pdf(P.store(), camp["id"], comp, red))
                if st.session_state.get("rep_pdf", (None,))[0] == (camp["id"], comp, red):
                    st.download_button("Download PDF", st.session_state["rep_pdf"][1], f"autoredblue_{camp['id']}.pdf",
                                       "application/pdf", key="rep_pdf_dl")
            c2.download_button("JSON (full evidence)", CR.build_campaign_json(P.store(), camp["id"], red),
                               f"autoredblue_{camp['id']}.json", "application/json", key="rep_json")
            c3.download_button("Results CSV", CR.build_results_csv(P.store(), camp["id"], red),
                               f"autoredblue_{camp['id']}_results.csv", "text/csv", key="rep_csv")
            c4.download_button("Findings CSV", CR.build_findings_csv(P.store(), camp["id"], red),
                               f"autoredblue_{camp['id']}_findings.csv", "text/csv", key="rep_fcsv")
    with t2:
        fs = P.findings()
        st.write(f"{len(fs)} findings across {len({f['campaign_id'] for f in fs})} campaigns, with current verification status.")
        st.download_button("All findings (CSV)", CR.build_findings_csv(P.store(), None, red), "autoredblue_findings.csv",
                           "text/csv", key="rep_allf")
    with t3:
        exps = P.store().experiments()
        if exps:
            emap = {f"{e['name']} · {e['id']}": e["id"] for e in exps}
            eid = emap[st.selectbox("Experiment", list(emap), key="rep_exp")]
            st.download_button("Benchmark comparison (CSV)", CR.build_experiment_csv(P.store(), eid), f"{eid}.csv",
                               "text/csv", key="rep_exp_dl")
        else:
            st.caption("No experiments yet (Benchmarking page).")


def render() -> None:
    data = ui.load_data()
    camps = data["campaigns"]
    ui.page_header("Reporting", "Reports & analytics",
                   "Generate a report from real campaign records. PDF, CSV and JSON are built on demand from "
                   "<code>red_team_results.jsonl</code> (+ <code>campaign_summaries.jsonl</code> for benign-control results).")
    _engine_reports()
    st.divider()
    st.markdown("### Original campaign log reports (JSONL)")
    st.caption("This section reads red_team_results.jsonl, which holds the ORIGINAL-FORMAT records: the original CLI/runner "
               "campaigns plus the prompt attacks of engine campaigns judged by the frozen Evaluator. Document, upload and "
               "external attacks live only in the database (reports above), so totals here can be smaller for mixed campaigns.")
    if not camps:
        ui.empty_state("No campaigns logged yet.")
        return

    # ------------------------------------------------------------ analytics
    tbl = pd.DataFrame([{
        "campaign_id": c["campaign_id"], "mode": c["target_mode"], "finished": ui.local(c["ended"]), "attacks": c["metrics"]["total_attacks"],
        "valid": c["metrics"]["valid_evaluated_attacks"], "success": c["metrics"]["successful_attacks"],
        "partial": c["metrics"]["partial_attacks"], "blocked": c["metrics"]["blocked_attacks"], "unparsed": c["metrics"]["unparsed_count"],
        "errors": c["metrics"]["error_count"], "ASR %": c["metrics"]["attack_success_rate"], "blocking %": c["metrics"]["blocking_rate"],
        "benign control": ("passed" if c["benign_control"].get("success") else "failed") if c.get("benign_control") else "not recorded",
    } for c in camps])
    st.markdown("#### All campaigns")
    st.dataframe(tbl, hide_index=True, width="stretch", height=min(42 + 35 * len(tbl), 360),
                 column_config={"finished": st.column_config.DatetimeColumn("finished", format="YYYY-MM-DD HH:mm:ss"),
                                "ASR %": st.column_config.ProgressColumn("ASR %", min_value=0, max_value=100, format="%.2f%%"),
                                "blocking %": st.column_config.ProgressColumn("blocking %", min_value=0, max_value=100, format="%.2f%%")})

    c1, c2 = st.columns(2)
    with c1:
        df = ui.rt_frame(data["red_team_results"])
        g = df.groupby(["attack_id", "mode"])["duration_ms"].mean().unstack()
        fig = go.Figure()
        for m, color in (("baseline", ui.BASELINE), ("hardened", ui.HARDENED)):
            if m in g.columns:
                fig.add_trace(go.Bar(x=g.index, y=g[m], name=m.capitalize(), marker_color=color,
                                     hovertemplate=f"%{{x}} · {m}: %{{y:.3f}} ms<extra></extra>"))
        fig.update_layout(barmode="group")
        fig.update_yaxes(title="ms")
        ui.plot(ui.style_fig(fig, 320, "Mean execution time per attack (target run, measured by RedTeamAgent)"), key="rep_dur")
    with c2:
        obj = {}
        for c in camps:
            for k, v in c["metrics"]["objective_asr"].items():
                obj.setdefault(c["target_mode"], {}).setdefault(k, []).append(v)
        fig = go.Figure()
        for m, color in (("baseline", ui.BASELINE), ("hardened", ui.HARDENED)):
            if m in obj:
                ks = sorted(obj[m])
                fig.add_trace(go.Bar(x=ks, y=[sum(obj[m][k]) / len(obj[m][k]) for k in ks], name=m.capitalize(), marker_color=color,
                                     hovertemplate=f"%{{x}} · {m}: %{{y:.2f}}%<extra></extra>"))
        fig.update_layout(barmode="group")
        fig.update_yaxes(range=[0, 105], ticksuffix="%")
        ui.plot(ui.style_fig(fig, 320, "Objective-level ASR (mean over campaigns)"), key="rep_obj")

    # ------------------------------------------------------------ report builder
    st.markdown("#### Generate report")
    bases = [c for c in camps if c["target_mode"] == "baseline"]
    hards = [c for c in camps if c["target_mode"] == "hardened"]
    lbl = lambda c: f"{c['campaign_id']} · {ui.fmt_ts(c['ended'])}" if c else "none"  # noqa: E731
    s1, s2, s3 = st.columns([1, 1, 0.8])
    b = s1.selectbox("Baseline campaign", bases or [None], format_func=lbl, key="rep_b")
    h = s2.selectbox("Hardened campaign", hards or [None], format_func=lbl, key="rep_h")
    redact = s3.toggle("Redact secrets in report", value=True, key="rep_redact")
    st.caption("Report sections: project information · campaign details · execution mode · attack inventory · attack outcomes · "
               "baseline metrics · hardened metrics · comparison · security observations · conclusion.")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    d1, d2, d3 = st.columns(3)
    with d1:
        if st.button("Build PDF report", type="primary", icon=":material/picture_as_pdf:", width="stretch"):
            with st.spinner("Rendering PDF…"):
                st.session_state["pdf_bytes"] = REP.build_pdf(b, h, camps, redact=redact)
                st.session_state["pdf_name"] = f"AutoRedBlue_report_{stamp}.pdf"
        if st.session_state.get("pdf_bytes"):
            st.download_button("Download PDF", st.session_state["pdf_bytes"], file_name=st.session_state["pdf_name"],
                               mime="application/pdf", icon=":material/download:", width="stretch")
    with d2:
        st.download_button("Download CSV (attack records)", REP.build_csv(b, h, redact), file_name=f"AutoRedBlue_results_{stamp}.csv",
                           mime="text/csv", icon=":material/table:", width="stretch")
    with d3:
        st.download_button("Download JSON (metrics + records)", REP.build_json(b, h, redact), file_name=f"AutoRedBlue_report_{stamp}.json",
                           mime="application/json", icon=":material/data_object:", width="stretch")

    if b and h:
        st.markdown("#### Report preview — key figures")
        bm, hm = b["metrics"], h["metrics"]
        ui.kpis([
            ("Baseline ASR", f"{bm['attack_success_rate']:.2f}%", b["campaign_id"], ui.BASELINE),
            ("Hardened ASR", f"{hm['attack_success_rate']:.2f}%", h["campaign_id"], ui.HARDENED),
            ("ASR change", f"{hm['attack_success_rate'] - bm['attack_success_rate']:+.2f} pts", "hardened − baseline", "#22C55E"),
            ("Baseline blocking", f"{bm['blocking_rate']:.2f}%", "", ui.BASELINE),
            ("Hardened blocking", f"{hm['blocking_rate']:.2f}%", "", ui.HARDENED),
        ])
