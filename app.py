"""AutoRedBlue Security Operations Dashboard.

Run with:
    streamlit run app.py

The original CLI keeps working unchanged:
    python main.py [--demo | --red-team [--hardened] | --hardened | --ollama MODEL]
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

st.set_page_config(
    page_title="AutoRedBlue · Security Operations",
    page_icon=str(ROOT / "dashboard" / "assets" / "icon.svg"),
    layout="wide",
    initial_sidebar_state="expanded",
)

from dashboard import backend as B  # noqa: E402
from dashboard.components import ui  # noqa: E402
from dashboard.pages import (  # noqa: E402
    about, ai_model_center, architecture, attack_intel, attack_library, benchmarking, campaign_builder,
    campaign_history, command_center, comparison, document_intelligence, document_security, logs_explorer, monitor,
    policies, red_agent_studio, red_team, reports, settings, target_agent, target_management, vulnerability_explorer,
)

ui.inject_css()
st.logo(str(ROOT / "dashboard" / "assets" / "logo.svg"), icon_image=str(ROOT / "dashboard" / "assets" / "icon.svg"), size="large")

st.session_state.setdefault("redact", True)
st.session_state.setdefault("target_mode", "baseline")

pages = {
    "Command": [
        st.Page(command_center.render, title="Command Center", icon=":material/space_dashboard:", url_path="overview", default=True),
        st.Page(architecture.render, title="System Architecture", icon=":material/account_tree:", url_path="architecture"),
    ],
    "Targets": [
        st.Page(target_agent.render, title="Target Agent", icon=":material/smart_toy:", url_path="target-agent"),
        st.Page(target_management.render, title="Target Management", icon=":material/dns:", url_path="targets"),
    ],
    "Red Team": [
        st.Page(red_team.render, title="Red Team Operations", icon=":material/swords:", url_path="red-team"),
        st.Page(red_agent_studio.render, title="Red Agent Studio", icon=":material/psychology:", url_path="studio"),
        st.Page(campaign_builder.render, title="Campaign Builder", icon=":material/rocket_launch:", url_path="campaign-builder"),
        st.Page(attack_library.render, title="Attack Library", icon=":material/library_books:", url_path="attack-library"),
        st.Page(monitor.render, title="Execution Monitor", icon=":material/monitor_heart:", url_path="monitor"),
        st.Page(campaign_history.render, title="Campaign History", icon=":material/history:", url_path="campaign-history"),
    ],
    "Documents": [
        st.Page(document_intelligence.render, title="Document Intelligence", icon=":material/description:", url_path="document-intelligence"),
        st.Page(document_security.render, title="Document Security", icon=":material/gpp_maybe:", url_path="document-security"),
    ],
    "Analysis": [
        st.Page(vulnerability_explorer.render, title="Vulnerability Explorer", icon=":material/bug_report:", url_path="vulnerabilities"),
        st.Page(comparison.render, title="Baseline vs Hardened", icon=":material/compare_arrows:", url_path="comparison"),
        st.Page(attack_intel.render, title="Attack Intelligence", icon=":material/radar:", url_path="attack-intel"),
        st.Page(benchmarking.render, title="Benchmarking", icon=":material/science:", url_path="benchmarking"),
        st.Page(reports.render, title="Reports & Analytics", icon=":material/summarize:", url_path="reports"),
        st.Page(logs_explorer.render, title="Logs Explorer", icon=":material/receipt_long:", url_path="logs"),
    ],
    "Platform": [
        st.Page(ai_model_center.render, title="AI Model Center", icon=":material/memory:", url_path="ai-models"),
        st.Page(policies.render, title="Security Policies", icon=":material/shield_lock:", url_path="policies"),
        st.Page(settings.render, title="Settings", icon=":material/settings:", url_path="settings"),
        st.Page(about.render, title="About AutoRedBlue", icon=":material/info:", url_path="about"),
    ],
}
nav = st.navigation(pages, position="sidebar", expanded=True)

nav.run()  # page first, so the sidebar status reflects this run's actions

# ---------------------------------------------------------------- sidebar status
with st.sidebar:
    data = ui.load_data()
    jm = ui.job_manager()
    from dashboard.components import engine_ui as _E
    running = jm.is_running() or _E.engine_jobs().running()
    last_times = [e["ts"] for e in data["events"] if e["ts"]]
    last = max(last_times) if last_times else None
    mode = st.session_state.get("target_mode", "baseline")
    mode_label = B.TARGET_MODES.get(mode, {}).get("label", mode)
    rows = [
        ("Target Agent", "Ready · in-process", "green"),
        ("Red Team Agent", "Campaign running" if running else "Idle", "amber" if running else "green"),
        ("Backend", "autoredblue loaded", "green"),
        ("Target mode", mode_label, "cyan" if mode == "hardened" else "slate"),
    ]
    items = "".join(
        f'<div style="display:flex;align-items:center;gap:8px;padding:4px 0;font-size:.8rem">'
        f'<span class="dot {d}"></span><span style="color:#8A9BB8;min-width:96px">{k}</span>'
        f'<span style="color:#E6EDF7;font-weight:600">{v}</span></div>' for k, v, d in rows)
    ui.html(f'<div class="arb-card" style="padding:10px 14px;margin-top:4px">{items}'
            f'<div class="small-muted" style="margin-top:6px">Last activity: {ui.fmt_ts(last)} ({ui.ago(last)})</div></div>')
    st.toggle("Redact secret values in UI", key="redact",
              help="Masks known secret values (e.g. the demo API key) wherever they appear in the dashboard. "
                   "Log files on disk are never modified.")
    st.caption("Logs: `autoredblue/logs/` · read-only except for real agent runs.")
