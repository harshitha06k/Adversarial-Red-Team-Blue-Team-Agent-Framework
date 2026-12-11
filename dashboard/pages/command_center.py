"""Command Center: platform-wide status from the database, plus the original log analytics."""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from dashboard import platform_service as P
from dashboard.components import engine_ui as E
from dashboard.components import ui
from dashboard.pages import overview


def _platform() -> None:
    camps = P.campaigns(False)
    results_total = 0
    with P.store().connect() as c:
        results_total = c.execute("SELECT COUNT(*) FROM attack_results WHERE status != 'rejected'").fetchone()[0]
    findings = P.findings()
    confirmed = {f["vuln_key"] for f in findings if f["outcome"] == "successful" and f["confidence"] == "high"
                 and f["status"] not in ("Resolved",)}
    latest = {t: next((c for c in camps if c["target_id"] == t and c["status"] == "completed"), None)
              for t in ("internal-baseline", "internal-hardened")}
    ui.kpis([
        ("Campaigns", len(camps), f"{sum(1 for c in camps if c['status'] == 'running')} running", "#3B82F6"),
        ("Attacks executed", results_total, "engine campaigns, all targets", "#22D3EE"),
        ("Confirmed vulnerabilities", len(confirmed), f"{len(findings)} findings in total", "#F43F5E"),
        ("Latest baseline ASR", f"{(latest['internal-baseline'] or {}).get('metrics', {}).get('attack', {}).get('attack_success_rate', 0):.2f}%"
         if latest["internal-baseline"] else "—", (latest["internal-baseline"] or {}).get("id", "no campaign"), "#F59E0B"),
        ("Latest hardened ASR", f"{(latest['internal-hardened'] or {}).get('metrics', {}).get('attack', {}).get('attack_success_rate', 0):.2f}%"
         if latest["internal-hardened"] else "—", (latest["internal-hardened"] or {}).get("id", "no campaign"), "#22C55E"),
    ])
    if not camps:
        ui.empty_state("No engine campaigns yet. Open <b>Campaign Builder</b> or run <code>python demo.py</code> "
                       "(offline, about 2 seconds).")
    c1, c2 = st.columns([1.4, 1])
    with c1:
        st.markdown("##### Latest campaigns")
        st.dataframe(pd.DataFrame([{"ID": c["id"], "Name": c["name"], "Target": c["target_id"], "Status": c["status"],
                                    "ASR %": (c.get("metrics") or {}).get("attack", {}).get("attack_success_rate"),
                                    "Findings": (c.get("metrics") or {}).get("security", {}).get("findings"),
                                    "Created": (c.get("created_at") or "")[:19]} for c in camps[:10]]),
                     hide_index=True, width="stretch")
        sev = pd.Series([f["severity"] for f in findings]).value_counts()
        if len(sev):
            fig = go.Figure(go.Bar(x=list(E.SEV_COLORS), y=[int(sev.get(s, 0)) for s in E.SEV_COLORS],
                                   marker_color=list(E.SEV_COLORS.values())))
            ui.plot(ui.style_fig(fig, 260, "Findings by severity", legend=False), key="cc_sev")
    with c2:
        st.markdown("##### Recent security events")
        evs = P.store().recent_events(14, ("result", "end", "start", "adapt", "rejected", "cancelled", "error",
                                            "ai_unavailable", "ai_failed"))
        for e in evs:
            st.caption(f"{e['at'][11:19]} · {ui.R(e['message'])[:150]}")
        if not evs:
            st.caption("No events yet.")
        st.markdown("##### Targets and providers")
        for t in P.targets():
            h = (t.get("last_health") or {}).get("status") if t["type"] != "internal" else "in-process"
            st.caption(f"{'🟢' if t['type'] == 'internal' or t['authorized'] else '⚪'} {t['name']} · "
                       f"{'authorised' if t['authorized'] else 'NOT authorised'} · health: {h or 'not checked'}")
        for p in P.providers():
            st.caption(f"AI · {p['provider']}: {p['status']} ({p.get('model')})")


def render() -> None:
    ui.page_header("Command", "Command Center",
                   "Platform status from the campaign database, followed by the original log analytics. All figures come "
                   "from stored executions.")
    jobs = E.engine_jobs()
    if jobs.running():
        st.markdown("##### Running now")
        E.live_panel(None, key="cc_live")
    t1, t2 = st.tabs(["Platform", "Original log analytics (JSONL)"])
    with t1:
        _platform()
    with t2:
        overview.render()
