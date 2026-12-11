"""Settings: effective configuration (masked), campaign defaults, data management."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from arb_config import ENV_FILE, load_settings
from dashboard import backend as B
from dashboard import platform_service as P
from dashboard.components import ui


def render() -> None:
    ui.page_header("Platform · Settings", "Settings",
                   "Security-relevant settings (API keys, document limits, external document processing, storage paths) "
                   "come from <code>.env</code> / environment variables and are shown read-only, so they cannot be "
                   "weakened from the browser. Campaign defaults are stored in the database.")
    s = load_settings()
    t1, t2, t3, t4 = st.tabs(["AI & execution defaults", "Security & documents", "External targets", "Data & retention"])
    with t1:
        d = P.store().get_setting("campaign_defaults", {}) or {}
        with st.form("defaults"):
            c1, c2 = st.columns(2)
            with c1:
                provider = st.selectbox("Default red-team provider", ["rule", "groq", "ollama"],
                                        index=["rule", "groq", "ollama"].index(d.get("provider", s.ai.provider if s.ai.provider in ("rule", "groq", "ollama") else "rule")))
                model = st.text_input("Default model", d.get("model", ""))
                max_attacks = st.number_input("Default max attacks", 1, 300, int(d.get("max_attacks", 80)))
            with c2:
                adaptive = st.toggle("Adaptive by default", value=bool(d.get("adaptive", False)))
                budget = st.number_input("Default adaptive budget", 0, 30, int(d.get("adaptive_budget", 6)))
                pace = st.slider("Default presentation pace (s)", 0.0, 2.0, float(d.get("pace_s", 0.0)), 0.1)
            if st.form_submit_button("Save defaults", type="primary"):
                P.store().set_setting("campaign_defaults", {"provider": provider, "model": model, "max_attacks": int(max_attacks),
                                                           "adaptive": adaptive, "adaptive_budget": int(budget), "pace_s": float(pace)})
                st.success("Saved. Campaign Builder uses these defaults.")
        st.markdown("##### AI configuration (from .env, masked)")
        ui.json_block(s.public_dict()["ai"])
        st.caption(f".env file: {'present' if ENV_FILE.exists() else 'not present'} at {ENV_FILE}. Copy .env.example to create it.")
    with t2:
        st.markdown("##### Document limits")
        ui.json_block(s.public_dict()["documents"])
        st.markdown(f"External AI processing of document passages: **{'ENABLED' if s.ai.allow_external_document_processing else 'disabled'}** "
                    "(AUTOREDBLUE_ALLOW_EXTERNAL_DOCUMENT_AI). When enabled, only the retrieved passages for a question "
                    "are sent, after instruction neutralisation and secret redaction.")
        if s.ai.allow_external_document_processing:
            st.warning("Retrieved document passages may be sent to the configured cloud provider.", icon=":material/warning:")
        st.markdown("##### Target security configurations")
        st.dataframe(pd.DataFrame([{"mode": k, **v} for k, v in B.TARGET_MODES.items()]), hide_index=True, width="stretch")
    with t3:
        ext = [t for t in P.targets() if t["type"] != "internal"]
        if ext:
            st.dataframe(pd.DataFrame([{"ID": t["id"], "Name": t["name"], "Authorised": t["authorized"],
                                        "Authorised at": t.get("authorized_at"), "Statement": t.get("authorization_note"),
                                        "Hosts": ", ".join(t["config"].get("allowed_hosts", [])),
                                        "Private addresses allowed": t["config"].get("allow_private")} for t in ext]),
                         hide_index=True, width="stretch")
        else:
            st.caption("No external targets configured. Add one in Target Management.")
    with t4:
        st.markdown(f"Database: `{s.db_path}` (schema v{P.store().schema_version()})")
        st.markdown(f"Logs: `{s.logs_dir}` · uploads: `{s.uploads_dir}` · reports: `{s.reports_dir}`")
        with P.store().connect() as c:
            counts = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in
                      ("campaigns", "attack_results", "findings", "attacks", "targets", "experiments", "ai_calls", "events")}
        st.dataframe(pd.DataFrame([{"table": k, "rows": v} for k, v in counts.items()]), hide_index=True, width="stretch")
        st.caption("Retention: nothing is deleted automatically. JSONL logs are append-only; campaigns are never overwritten; "
                   "schema migrations take a backup first.")
        c1, c2 = st.columns(2)
        with c1:
            if st.button("Back up database now", icon=":material/backup:"):
                st.success(f"Backup written: {P.backup_database()}")
        with c2:
            if st.button("Import historical JSONL logs (read-only)", icon=":material/upload_file:"):
                st.success(f"Import result: {P.import_legacy_logs()}")
