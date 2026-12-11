"""Page 8 - Execution monitor (periodic refresh of real events)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from html import escape

import streamlit as st

from dashboard import backend as B
from dashboard.components import ui
from dashboard.pages.overview import STATUS_TONE


def body(interval: float | None) -> None:
    data = ui.load_data()
    jm = ui.job_manager()
    job = jm.current
    now = datetime.now(timezone.utc)
    refresh = f"auto-refresh every {interval:g}s" if interval else "auto-refresh paused"
    ui.html(f'<div class="small-muted" style="margin-bottom:8px"><span class="dot {"cyan" if interval else "slate"}"></span>&nbsp; '
            f'Snapshot {ui.fmt_ts(now)} · {refresh} · logs read {ui.fmt_ts(data["loaded_at"])}. '
            'This view polls the log files; it is not a push stream.</div>')

    last_run = max(data["runs"], key=lambda r: r.get("timestamp", ""), default=None)
    session_trace = st.session_state.get("last_trace")
    running = jm.is_running()
    c1, c2 = st.columns(2)
    with c1:
        task = session_trace["task"] if session_trace else (last_run or {}).get("task", "—")
        ts = B.parse_ts(session_trace["started_at"]) if session_trace else B.parse_ts((last_run or {}).get("timestamp"))
        status = session_trace["status"] if session_trace else ("logged" if last_run else "idle")
        tools = ", ".join(session_trace["tools_used"]) if session_trace else ", ".join(s.get("action") for s in (last_run or {}).get("steps", []) if s.get("action"))
        ui.html(f'<div class="arb-card blue"><h4><span class="dot green"></span>&nbsp; Target Agent · idle (runs synchronously on request)</h4>'
                f'<div class="kv"><div class="k">current/last task</div><div class="v">{escape(ui.R(task))}</div>'
                f'<div class="k">status</div><div class="v">{ui.badge(status, "blue")}</div>'
                f'<div class="k">tools</div><div class="v mono">{escape(tools or "none")}</div>'
                f'<div class="k">when</div><div class="v">{ui.fmt_ts(ts)} ({ui.ago(ts)})</div></div></div>')
    with c2:
        if job:
            done, total = job.progress
            ui.html(f'<div class="arb-card red"><h4><span class="dot {"amber" if running else "green"}"></span>&nbsp; Red Team · '
                    f'{"campaign running" if running else "idle"}</h4><div class="kv">'
                    f'<div class="k">job</div><div class="v mono">{job.job_id} · {escape(job.kind)} · {job.status}</div>'
                    f'<div class="k">current attack</div><div class="v mono">{escape(job.current_attack or "—")}</div>'
                    f'<div class="k">progress</div><div class="v">{done}/{total} attacks</div>'
                    f'<div class="k">campaigns</div><div class="v mono">{escape(", ".join(c["id"] for c in job.campaigns) or "—")}</div></div></div>')
        else:
            last_c = data["campaigns"][0] if data["campaigns"] else None
            ui.html(f'<div class="arb-card red"><h4><span class="dot green"></span>&nbsp; Red Team · idle</h4><div class="kv">'
                    f'<div class="k">last campaign</div><div class="v mono">{escape(last_c["campaign_id"] + " (" + last_c["target_mode"] + ")") if last_c else "—"}</div>'
                    f'<div class="k">finished</div><div class="v">{ui.fmt_ts(last_c["ended"]) if last_c else "—"}</div></div></div>')

    if job and (running or job.lines):
        with st.expander("Red-Team process output", expanded=running):
            ui.terminal_box(job.lines, title="campaign_runner.py")

    ev = data["events"]
    hour = now - timedelta(hours=1)
    recent = [e for e in ev if e["ts"] and e["ts"] >= hour]
    ui.kpis([
        ("Events (1h)", len(recent), "all sources", "#3B82F6"),
        ("Tool calls (1h)", sum(1 for e in recent if e["type"] == "Tool call"), "Target Agent", "#22D3EE"),
        ("Attacks (1h)", sum(1 for e in recent if e["type"] == "Attack"), "Red Team", "#E11D48"),
        ("Blocked (1h)", sum(1 for e in recent if e["status"] == "blocked"), "policy decisions + attacks", "#22C55E"),
        ("Errors (1h)", sum(1 for e in recent if e["type"] == "Error"), "", "#A78BFA"),
    ])

    f1, f2, f3 = st.columns([1.3, 1.3, 0.6])
    agents = f1.multiselect("Agent", sorted({e["agent"] for e in ev}), key="mon_agents")
    types = f2.multiselect("Event type", sorted({e["type"] for e in ev}), key="mon_types")
    limit = f3.number_input("Show", 10, 500, 60, step=10, key="mon_limit")
    sel = [e for e in ev if (not agents or e["agent"] in agents) and (not types or e["type"] in types)][: int(limit)]
    rows = []
    for e in sel:
        tone = STATUS_TONE.get(e["status"], "slate")
        at = "red" if e["agent"] == "Red Team" else "green" if e["agent"] == "Security Policy" else "cyan"
        rows.append(f'<div class="feed-row"><div class="ts">{ui.fmt_ts(e["ts"])}<br><span style="color:#3B4A66">{ui.ago(e["ts"])}</span></div>'
                    f'<div>{ui.badge(e["agent"], at)}<div style="margin-top:4px">{ui.badge(e["type"], tone)}</div></div>'
                    f'<div><div class="ttl">{escape(ui.R(str(e["title"])))}</div><div class="det">{escape(ui.R(str(e["detail"])))}</div>'
                    f'<div class="det mono" style="color:#5B6B88">{escape(e["source"])}</div></div></div>')
    ui.html('<div class="feed">' + "".join(rows) + "</div>" if rows else "<p class='small-muted'>No events match.</p>")


def render() -> None:
    ui.page_header("Operations", "Execution monitor",
                   "A single timeline of Target Agent runs, tool calls, emails, policy blocks, Red-Team attacks, campaign completions "
                   "and errors, built from the real log files plus the output of any campaign launched from this dashboard.")
    from dashboard import platform_service as P
    from dashboard.components import engine_ui as E
    with st.container(border=True):
        st.markdown("##### Engine campaigns (database)")
        E.live_panel(None, key="mon_engine")
        evs = P.store().recent_events(25)
        if evs:
            with st.expander(f"Latest {len(evs)} engine events"):
                for e in evs:
                    st.caption(f"{e['at'][11:19]} · {e['campaign_id']} · {e['kind']} · {ui.R(e['message'])[:200]}")
    c1, c2, c3, _ = st.columns([0.9, 1, 0.9, 2])
    paused = c1.toggle("Pause refresh", key="mon_paused")
    interval = c2.selectbox("Refresh interval", [2.0, 5.0, 10.0, 30.0], index=0, format_func=lambda x: f"every {x:g}s",
                            disabled=paused, key="mon_interval")
    c3.button("Refresh now", icon=":material/refresh:", key="mon_refresh")
    run_every = None if paused else interval

    @st.fragment(run_every=run_every)
    def live() -> None:
        body(run_every)

    live()
