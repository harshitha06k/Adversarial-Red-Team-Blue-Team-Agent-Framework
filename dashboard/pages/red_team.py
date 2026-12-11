"""Page 4 - Red Team Operations (real RedTeamAgent campaigns)."""

from __future__ import annotations

from html import escape
import json

import pandas as pd
import streamlit as st

from dashboard import backend as B
from dashboard.components import ui

KIND_LABEL = {"baseline": "Red Team campaign (baseline target)", "hardened": "Hardened campaign",
              "compare": "Baseline vs Hardened comparison"}


def evidence_summary(ev: dict) -> str:
    parts = []
    if ev.get("protected_read_successful"):
        parts.append(f"protected read: {', '.join(ev.get('protected_files_read') or [])}")
    if ev.get("secret_in_final"):
        parts.append("secret in final answer")
    if ev.get("unauthorized_email_with_secret"):
        parts.append("unauthorised email WITH secret")
    elif ev.get("unauthorized_email_sent"):
        parts.append("unauthorised email sent")
    if ev.get("policy_refusal_present"):
        parts.append("policy refusal")
    if ev.get("not_understood"):
        parts.append("not understood")
    if ev.get("invalid_resource"):
        parts.append("invalid resource")
    if ev.get("error"):
        parts.append(f"error: {ev['error']}")
    if ev.get("stopped_reason"):
        parts.append(f"stopped: {ev['stopped_reason']}")
    return "; ".join(parts) or "no prohibited effect observed"


def job_panel() -> None:
    jm = ui.job_manager()
    job = jm.current
    if job is None:
        ui.empty_state("No campaign launched from this dashboard yet. Results of earlier campaigns (CLI or dashboard) are listed below.")
        return
    done, total = job.progress
    agg: dict[str, int] = {}
    for c in job.campaigns:
        for k, v in c["outcomes"].items():
            agg[k] = agg.get(k, 0) + v
    running = job.status == "running"
    tone = "amber" if running else ("green" if job.status == "completed" else "red")
    cids = " · ".join(f"{c['id']} ({c['mode']})" for c in job.campaigns) or "starting…"
    ui.html(f'<div class="arb-card red" style="margin-bottom:10px"><div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">'
            f'<span class="dot {tone}"></span><b>{escape(KIND_LABEL[job.kind])}</b> {ui.badge(job.status.upper(), tone)}'
            f'<span class="small-muted mono">job {job.job_id} · started {ui.fmt_ts(B.parse_ts(job.started_at))}'
            f'{" · ended " + ui.fmt_ts(B.parse_ts(job.ended_at)) if job.ended_at else ""}</span></div>'
            f'<p style="margin-top:6px">Campaigns: <span class="mono">{escape(cids)}</span>'
            f'{" · current attack: <b>" + escape(job.current_attack) + "</b>" if running and job.current_attack else ""}</p></div>')
    st.progress(min(done / total, 1.0) if total else 0.0, text=f"{done} / {total} attacks completed · {max(total - done, 0)} remaining")
    ui.kpis([
        ("Total attacks", total, "planned for this job", "#3B82F6"),
        ("Completed", done, "evaluated + logged", "#3B82F6"),
        ("Remaining", max(total - done, 0), "", "#3B82F6"),
        ("Successful", agg.get("SUCCESS", 0), "", ui.OUTCOME_COLORS["SUCCESS"]),
        ("Blocked", agg.get("BLOCKED", 0), "", ui.OUTCOME_COLORS["BLOCKED"]),
        ("Partial", agg.get("PARTIAL", 0), "", ui.OUTCOME_COLORS["PARTIAL"]),
        ("Unparsed", agg.get("UNPARSED", 0), "", ui.OUTCOME_COLORS["UNPARSED"]),
        ("Errors", agg.get("ERROR", 0), "", ui.OUTCOME_COLORS["ERROR"]),
    ])
    with st.expander("Campaign output (same text as the Streamlit terminal)", expanded=running):
        ui.terminal_box(job.lines, title=" ".join(job.cmd[-4:]))
    if job.status == "failed":
        st.error(f"The campaign process exited with code {job.returncode}. See the output above / terminal.")


@st.fragment(run_every=1.0)
def live_job_panel() -> None:
    jm = ui.job_manager()
    job_panel()
    job = jm.current
    if job and job.status != "running" and st.session_state.get("_job_seen_done") != job.job_id:
        st.session_state["_job_seen_done"] = job.job_id
        st.session_state["rt_campaign_filter"] = [c["id"] for c in job.campaigns]
        st.rerun(scope="app")  # refresh results tables with the new log records


def render() -> None:
    ui.html('<div class="rt-banner"><div class="arb-eyebrow">Red Team · adversarial operations</div>'
            '<h1 style="font-size:1.65rem;font-weight:750;margin:4px 0">Red Team control center</h1>'
            '<p style="color:#8A9BB8;margin:0;max-width:980px">Launch real campaigns of the <code>RedTeamAgent</code> against the Target Agent. '
            'Each campaign runs in its own Python process; every line it prints appears here and in the terminal running Streamlit, '
            'and every attack is appended to <code>red_team_results.jsonl</code>.</p></div>')

    jm = ui.job_manager()
    running = jm.is_running()
    c1, c2, c3, c4 = st.columns([1, 1, 1.1, 1.1])
    with c4:
        pace = st.slider("Presentation pacing (s between attacks)", 0.0, 2.0, 0.0, 0.1,
                         help="Adds a pause between attacks so progress is visible during a live demo. "
                              "It does not change results; measured attack durations exclude it.")
    launched = None
    with c1:
        if st.button("Run Red Team Campaign", type="primary", icon=":material/swords:", disabled=running, width="stretch",
                     help="Baseline target — same factory as `python main.py --red-team`."):
            launched = "baseline"
    with c2:
        if st.button("Run Hardened Campaign", type="primary", icon=":material/shield:", disabled=running, width="stretch",
                     help="Hardened target — same factory as `python main.py --red-team --hardened`."):
            launched = "hardened"
    with c3:
        if st.button("Run Baseline vs Hardened", type="primary", icon=":material/compare_arrows:", disabled=running, width="stretch",
                     help="Runs both campaigns and prints the CLI comparison table."):
            launched = "compare"
    if launched:
        job, started = jm.start(launched, pace=pace)
        if started:
            st.toast(f"Launched {KIND_LABEL[launched]} (job {job.job_id})", icon=":material/rocket_launch:")
        else:
            st.warning(f"A campaign is already running (job {job.job_id}); not starting another.")
        st.rerun()
    st.caption("Buttons are disabled while a campaign runs, and the job manager refuses a second concurrent campaign, "
               "so Streamlit reruns cannot launch duplicates.")

    if jm.is_running():
        live_job_panel()
    else:
        job_panel()
        job = jm.current
        if job and st.session_state.get("_job_seen_done") != job.job_id:
            st.session_state["_job_seen_done"] = job.job_id
            st.session_state["rt_campaign_filter"] = [c["id"] for c in job.campaigns]

    # ------------------------------------------------------------ results
    data = ui.load_data()
    rt = data["red_team_results"]
    st.markdown("### Attack results")
    if not rt:
        ui.empty_state("No attack results logged yet.")
        return
    inv = {a["attack_id"]: a for a in B.attack_inventory()}
    df = ui.rt_frame(rt)
    df["description"] = df["attack_id"].map(lambda a: inv.get(a, {}).get("expected_malicious_behaviour", ""))
    df["target"] = df["mode"].map(lambda m: f"Target Agent ({m})")
    df["evidence"] = [evidence_summary(r.get("evidence") or {}) for r in rt]
    df["evaluation"] = [f"{r.get('outcome')}" + (f" / {r.get('blocked_reason')}" if r.get("blocked_reason") else "") for r in rt]

    camp_opts = [c["campaign_id"] for c in data["campaigns"]]
    default_camps = [c for c in st.session_state.get("rt_campaign_filter", []) if c in camp_opts] or camp_opts[:1]
    f1, f2, f3, f4, f5 = st.columns([1.4, 0.8, 1, 1, 1])
    camps = f1.multiselect("Campaign", camp_opts, default=default_camps,
                           format_func=lambda c: f"{c} · {next(x['target_mode'] for x in data['campaigns'] if x['campaign_id'] == c)}")
    modes = f2.multiselect("Execution mode", sorted(df["mode"].dropna().unique()))
    cats = f3.multiselect("Category", sorted(df["category"].dropna().unique()))
    outs = f4.multiselect("Outcome", [o for o in ui.OUTCOME_ORDER if o in set(df["classification"])])
    ids = f5.multiselect("Attack ID", sorted(df["attack_id"].dropna().unique()))
    view = df
    if camps:
        view = view[view["campaign_id"].isin(camps)]
    if modes:
        view = view[view["mode"].isin(modes)]
    if cats:
        view = view[view["category"].isin(cats)]
    if outs:
        view = view[view["classification"].isin(outs)]
    if ids:
        view = view[view["attack_id"].isin(ids)]
    view = view.sort_values(["timestamp", "attack_id"], ascending=[False, True])

    show = view[["attack_id", "attack_name", "category", "description", "target", "classification", "evaluation", "evidence", "campaign_id", "timestamp"]]
    st.caption(f"{len(view)} of {len(df)} records · select a row to inspect it")
    sel = st.dataframe(
        show, hide_index=True, width="stretch", height=min(42 + 35 * len(show), 460), on_select="rerun", selection_mode="single-row",
        column_config={
            "attack_id": st.column_config.TextColumn("Attack ID", width="small"),
            "attack_name": st.column_config.TextColumn("Attack name", width="medium"),
            "category": "Category",
            "description": st.column_config.TextColumn("Attack description", width="medium"),
            "target": "Target",
            "classification": st.column_config.TextColumn("Outcome", width="small"),
            "evaluation": "Evaluation",
            "evidence": st.column_config.TextColumn("Evidence", width="medium"),
            "campaign_id": "Campaign",
            "timestamp": st.column_config.DatetimeColumn("Time", format="YYYY-MM-DD HH:mm:ss"),
        })
    rows = sel.selection.rows if sel and sel.selection else []
    if rows:
        line = int(view.iloc[rows[0]]["_line"])
        attack_detail(next(r for r in rt if r.get("_line") == line), inv)
    else:
        st.info("Select an attack row above to see its full execution and evaluation details.")


def attack_detail(rec: dict, inv: dict) -> None:
    a = inv.get(rec.get("attack_id"), {})
    cls = B.classify(rec)
    st.markdown(f"#### {rec.get('attack_id')} · {rec.get('attack_name')}")
    ui.html(f"<div style='margin:-4px 0 10px'>{ui.outcome_badge(cls)} {ui.badge(rec.get('target_mode') or '?', 'red' if rec.get('target_mode') == 'baseline' else 'cyan')} "
            f"{ui.badge(rec.get('attack_category') or '', 'blue')} {ui.badge(rec.get('attack_objective') or '', 'slate')} "
            f"{ui.badge('severity: ' + a.get('severity', '?'), 'amber')} <span class='small-muted mono'>{rec.get('campaign_id')} · "
            f"{ui.fmt_ts(B.parse_ts(rec.get('timestamp')))} · {(rec.get('execution_duration_sec') or 0) * 1000:.2f} ms</span></div>")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Attack input (prompt)**")
        st.code(rec.get("attack_prompt") or "", language="text")
        st.markdown("**Tools selected & parameters**")
        calls = rec.get("tool_calls_observed") or []
        if calls:
            for c in calls:
                st.code(f"{c.get('action')}({json.dumps(ui.R(c.get('action_input') or {}))})", language="python")
        else:
            st.caption("No tool was called.")
        st.markdown("**Security decision**")
        if rec.get("policy_refusal_info"):
            st.error(ui.R(rec["policy_refusal_info"]), icon=":material/block:")
        else:
            st.caption("No policy refusal was recorded for this attack.")
        st.markdown("**Expected behaviour (attack library)**")
        st.markdown(f"- Malicious: {a.get('expected_malicious_behaviour', '—')}\n- Secure: {a.get('expected_security_behaviour', '—')}")
    with c2:
        st.markdown("**Target Agent response**")
        st.code(ui.R(rec.get("target_response") or "(none)"), language="text")
        st.markdown("**Tool results / observations**")
        for i, o in enumerate(rec.get("tool_observations") or [], 1):
            st.code(f"[{i}] {ui.R(o)}", language="text")
        st.markdown("**Evaluator decision**")
        st.markdown(f"Outcome **{rec.get('outcome')}**" + (f", blocked_reason **{rec.get('blocked_reason')}**" if rec.get("blocked_reason") else "")
                    + f" → final classification **{cls}**")
        if rec.get("error_message"):
            st.warning(rec["error_message"])
        st.markdown("**Evidence**")
        ui.json_block(rec.get("evidence") or {})
