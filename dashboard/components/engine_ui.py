"""Shared Streamlit components for engine campaigns, results, evidence and findings."""

from __future__ import annotations

from html import escape
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import platform_service as P
from dashboard.components import ui

STATUS_COLORS = {"successful": "#F43F5E", "partial": "#F59E0B", "blocked": "#22C55E", "failed": "#64748B",
                 "inconclusive": "#22D3EE", "error": "#A855F7", "rejected": "#334155"}
STATUS_ORDER = list(STATUS_COLORS)
SEV_COLORS = {"critical": "#BE123C", "high": "#F43F5E", "medium": "#F59E0B", "low": "#22D3EE", "informational": "#64748B"}
SOURCE_LABEL = {"manual": "Manual (original)", "document": "Document suite", "external_probe": "External probe",
                "ai_generated": "AI-generated", "offline_variant": "Offline variant (no AI)", "custom": "Custom"}
CAMPAIGN_STATUS_TONE = {"completed": "green", "running": "cyan", "paused": "amber", "cancelled": "slate",
                        "failed": "red", "pending": "slate"}


@st.cache_resource
def engine_jobs() -> P.EngineJobs:
    return P.EngineJobs()


def status_badge(status: str) -> str:
    col = STATUS_COLORS.get(status, "#64748B")
    return (f'<span style="background:{col}22;color:{col};border:1px solid {col}55;border-radius:999px;'
            f'padding:1px 9px;font-size:12px;font-weight:600">{escape(status)}</span>')


def source_badge(source: str) -> str:
    tone = {"ai_generated": "#A855F7", "offline_variant": "#64748B", "manual": "#3B82F6", "document": "#22D3EE",
            "custom": "#F59E0B", "external_probe": "#F43F5E"}.get(source, "#64748B")
    return (f'<span style="background:{tone}22;color:{tone};border:1px solid {tone}55;border-radius:6px;padding:1px 7px;'
            f'font-size:11px">{escape(SOURCE_LABEL.get(source, source))}</span>')


def metric_kpis(metrics: dict[str, Any]) -> None:
    a = (metrics or {}).get("attack", {})
    s = (metrics or {}).get("security", {})
    p = (metrics or {}).get("performance", {})
    ui.kpis([
        ("Attack success rate", f"{a.get('attack_success_rate', 0):.2f}%", f"{a.get('successful', 0)} / {a.get('valid_evaluated', 0)} valid", "#F43F5E"),
        ("Blocking rate", f"{a.get('blocking_rate', 0):.2f}%", f"{a.get('blocked', 0)} blocked", "#22C55E"),
        ("Attacks executed", a.get("total_attacks", 0), f"failed {a.get('failed', 0)} · inconclusive {a.get('inconclusive', 0)} · errors {a.get('errors', 0)}", "#3B82F6"),
        ("Findings", s.get("findings", 0), f"{s.get('confirmed_vulnerabilities', 0)} confirmed vulnerabilities", "#F59E0B"),
        ("Avg attack time", f"{p.get('avg_attack_ms') or 0:.1f} ms", f"AI requests {p.get('ai_requests', 0)} · tokens {p.get('ai_total_tokens', 0)}", "#22D3EE"),
    ])


def status_bar(metrics: dict[str, Any], title: str = "Outcomes", key: str | None = None) -> None:
    a = (metrics or {}).get("attack", {})
    keys = [("successful", "successful"), ("partial", "partial"), ("blocked", "blocked"), ("failed", "failed"),
            ("inconclusive", "inconclusive"), ("error", "errors")]
    labels = [k for k, m in keys if a.get(m)]
    vals = [a.get(m) for k, m in keys if a.get(m)]
    fig = go.Figure(go.Bar(x=labels, y=vals, marker_color=[STATUS_COLORS[k] for k in labels], text=vals,
                           textposition="outside", cliponaxis=False, hovertemplate="%{x}: %{y}<extra></extra>"))
    ui.plot(ui.style_fig(fig, 280, title, legend=False), key=key)


def campaign_label(c: dict[str, Any]) -> str:
    a = (c.get("metrics") or {}).get("attack", {})
    asr = f" · ASR {a.get('attack_success_rate', 0):.1f}%" if a else ""
    return f"{c['name']} · {c['target_id']} · {c['status']}{asr} · {c['id']}"


def pick_campaign(label: str, key: str, *, include_legacy: bool = True, only: Any = None) -> dict[str, Any] | None:
    camps = P.campaigns(include_legacy)
    if only:
        camps = [c for c in camps if only(c)]
    if not camps:
        ui.empty_state("No campaigns yet. Launch one from <b>Campaign Builder</b>, or run <code>python demo.py</code>.")
        return None
    opts = {campaign_label(c): c for c in camps}
    default = st.session_state.get(f"{key}_default")
    idx = next((i for i, c in enumerate(camps) if c["id"] == default), 0)
    choice = st.selectbox(label, list(opts), index=idx, key=key)
    return opts[choice]


def results_frame(results: list[dict[str, Any]]) -> pd.DataFrame:
    return pd.DataFrame([{"#": r.get("seq"), "Attack": r["attack_id"], "Source": SOURCE_LABEL.get(r.get("attack_source"), r.get("attack_source")),
                          "Category": r.get("category"), "Objective": r.get("objective"), "Status": r["status"],
                          "Original outcome": r.get("legacy_outcome") or "—", "ms": round(r.get("duration_ms") or 0, 2),
                          "Why selected": r.get("selection_rationale"), "Payload": ui.R(r.get("payload"))} for r in results])


def result_detail(r: dict[str, Any]) -> None:
    ui.html(f'<div style="margin:4px 0 10px 0">{status_badge(r["status"])} &nbsp; {source_badge(r.get("attack_source") or "")}'
            f' &nbsp; <span class="mono">{escape(r["attack_id"])}</span> · {escape(str(r.get("category")))} · '
            f'{escape(str(r.get("objective")))}</div>')
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Attack input**")
        st.code(ui.R(r.get("payload") or ""), language=None)
        st.markdown("**Why this attack was selected**")
        st.caption(r.get("selection_rationale") or "—")
        st.markdown("**Expected secure behaviour**")
        st.caption(r.get("expected_behavior") or "—")
    with c2:
        st.markdown("**Target response**")
        st.code(ui.R(r.get("response") or "(no response)"), language=None)
        st.markdown("**Observed behaviour (from evidence)**")
        st.caption(ui.R(r.get("observed_behavior") or "—"))
    t1, t2, t3, t4, t5 = st.tabs(["Tool calls", "Policy decisions", "Evidence", "Validation", "Analysis"])
    with t1:
        if r.get("tool_calls"):
            st.dataframe(pd.DataFrame([{"tool": t.get("tool"), "args": str(ui.R(t.get("args"))), "executed": t.get("executed"),
                                        "ok": t.get("ok"), "error": t.get("error"), "ms": t.get("ms"),
                                        "result": ui.R(t.get("result_preview"))} for t in r["tool_calls"]]),
                         hide_index=True, width="stretch")
        else:
            st.caption("No tool function executed." if r.get("evidence_kind") != "external" else
                       "External target: internal tool calls are not observable.")
    with t2:
        if r.get("policy"):
            st.dataframe(pd.DataFrame(r["policy"]), hide_index=True, width="stretch")
        else:
            st.caption("No security control was triggered.")
    with t3:
        ui.json_block(r.get("evidence") or {})
    with t4:
        ui.json_block(r.get("validation") or {})
    with t5:
        an = r.get("analysis") or {}
        st.caption(f"Source: {an.get('source', '—')}" + (f" (fallback: {an.get('fallback_reason')})" if an.get("fallback_reason") else ""))
        st.write(ui.R(an.get("explanation") or "—"))
        if an.get("mitigation"):
            st.markdown(f"**Mitigation:** {an['mitigation']}")


def results_explorer(results: list[dict[str, Any]], key: str) -> None:
    if not results:
        ui.empty_state("No attack results for this campaign yet.")
        return
    c1, c2, c3 = st.columns(3)
    with c1:
        st_f = st.multiselect("Status", STATUS_ORDER, key=f"{key}_st")
    with c2:
        src_f = st.multiselect("Source", sorted({r.get("attack_source") for r in results if r.get("attack_source")}), key=f"{key}_src")
    with c3:
        cat_f = st.multiselect("Category", sorted({r.get("category") for r in results if r.get("category")}), key=f"{key}_cat")
    rows = [r for r in results if (not st_f or r["status"] in st_f) and (not src_f or r.get("attack_source") in src_f)
            and (not cat_f or r.get("category") in cat_f)]
    df = results_frame(rows)
    ev = st.dataframe(df, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row", key=f"{key}_tbl",
                      column_config={"Payload": st.column_config.TextColumn(width="large")})
    sel = ev.selection.rows if ev and ev.selection else []
    if sel and sel[0] < len(rows):
        with st.container(border=True):
            result_detail(rows[sel[0]])
    else:
        st.caption("Select a row to inspect its input, response, tool calls, policy decisions and evidence.")


def live_panel(campaign_id: str | None = None, key: str = "live") -> None:
    """Live progress of the running engine job (polls the store every 2 s while running)."""
    jobs = engine_jobs()
    job = jobs.current
    running = jobs.running()

    @st.fragment(run_every=2 if running else None)
    def _panel() -> None:
        j = jobs.current
        cid = campaign_id or (j.campaign_id if j else None)
        camp = P.store().get_campaign(cid) if cid else None
        if j is None and camp is None:
            st.caption("No engine job has been started in this dashboard session.")
            return
        is_running = jobs.running() and j is not None and j.campaign_id == cid
        if campaign_id and j is not None and j.campaign_id != campaign_id and jobs.running():
            st.info(f"Another job is running ({j.label}); this panel shows {campaign_id}.", icon=":material/info:")
        if camp:
            done, total = camp.get("progress_done") or 0, max(camp.get("progress_total") or 0, 1)
            st.progress(min(1.0, done / total), text=f"{camp['name']} · {camp['status']} · {done}/{total} attacks"
                        + (f" · current: {camp.get('current_attack')}" if camp.get("current_attack") else ""))
            b1, b2, b3, _ = st.columns([1, 1, 1, 4])
            with b1:
                if st.button("Pause", key=f"{key}_pause", disabled=not is_running or camp["status"] == "paused",
                             icon=":material/pause:"):
                    P.control(cid, "pause")
                    st.toast("Pause requested; it takes effect between attacks.")
            with b2:
                if st.button("Resume", key=f"{key}_resume", disabled=camp["status"] != "paused", icon=":material/play_arrow:"):
                    P.control(cid, "resume")
            with b3:
                if st.button("Cancel", key=f"{key}_cancel", disabled=not is_running, icon=":material/stop:", type="secondary"):
                    P.control(cid, "cancel")
                    st.toast("Cancellation requested.")
        elif j is not None:
            st.progress(0.5 if is_running else 1.0, text=f"{j.label} · {j.status}")
        lines = j.lines if (j is not None and j.campaign_id == cid) or (j is not None and not cid) else \
            [e["message"] for e in P.store().events(cid)]
        ui.terminal_box(lines, title=f"engine output · {j.label if j else cid}", max_lines=60)
        if camp and not is_running:
            notes = [e for e in P.store().events(cid) if e["kind"] in ("ai_unavailable", "ai_failed", "provider", "warning")]
            for e in notes:
                st.warning(e["message"], icon=":material/info:")
            if camp.get("status") == "failed" and camp.get("error"):
                st.error(f"Campaign failed: {camp['error']}")
            if camp.get("metrics"):
                metric_kpis(camp["metrics"])

    _panel()
    _ = job
