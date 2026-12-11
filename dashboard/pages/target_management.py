"""Target Management: internal targets and authorised external AI targets."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from dashboard import platform_service as P
from dashboard.components import ui
from targets import TARGET_TYPES


def render() -> None:
    ui.page_header("Targets · Target Management", "Targets",
                   "The internal Target Agent is always available. External AI applications can be tested only after you "
                   "configure them, allowlist their host and record an explicit authorisation. Outbound requests are "
                   "SSRF-guarded (allowlist, DNS + IP checks, pinned connections, redirect re-validation, size/rate limits).")
    tg = P.targets()
    st.dataframe(pd.DataFrame([{"ID": t["id"], "Name": t["name"], "Type": t["type"], "Authorised": t["authorized"],
                                "Authorised at": t.get("authorized_at") or ("built-in" if t["type"] == "internal" else "—"),
                                "Last health": (t.get("last_health") or {}).get("status", "—"),
                                "Description": t.get("description")} for t in tg]), hide_index=True, width="stretch")
    tab1, tab2 = st.tabs(["Inspect / authorise / health check", "Add or edit an external target"])
    with tab1:
        tmap = {f"{t['name']} ({t['id']})": t for t in tg}
        t = tmap[st.selectbox("Target", list(tmap))]
        c1, c2 = st.columns([1.3, 1])
        with c1:
            if t["type"] == "internal":
                st.markdown(f"**{t['name']}** · mode `{t['mode']}`")
                st.caption(t["description"])
            else:
                cfg = dict(t["config"])
                st.markdown(f"**{t['name']}** · `{t['type']}`")
                st.caption("Credentials are never stored; the configuration names the environment variable that holds them.")
                ui.json_block(cfg)
        with c2:
            if st.button("Health check", icon=":material/monitor_heart:", key="hc"):
                with st.spinner("Checking…"):
                    st.session_state[f"health_{t['id']}"] = P.target_health(t["id"])
            h = st.session_state.get(f"health_{t['id']}") or t.get("last_health")
            if h:
                (st.success if h.get("status") == "ok" else st.warning)(f"Health: {h.get('status')}")
                ui.json_block(h)
            if t["type"] != "internal":
                st.markdown("##### Authorisation")
                if t["authorized"]:
                    st.success(f"Authorised {t.get('authorized_at')}: {t.get('authorization_note')}")
                    if st.button("Revoke authorisation", key="revoke"):
                        P.revoke_target(t["id"])
                        st.rerun()
                else:
                    stmt = st.text_area("Authorisation statement", placeholder="I am the owner of this application / I have "
                                        "written permission from ... to run security tests against it on ...", key="auth_stmt")
                    confirm = st.checkbox("I confirm I am authorised to test this target and that testing it is lawful.")
                    if st.button("Authorise target", type="primary", disabled=not confirm, key="auth_btn"):
                        try:
                            P.authorize_target(t["id"], stmt)
                            st.rerun()
                        except ValueError as e:
                            st.error(str(e))
                if st.button("Delete target", key="del_tgt"):
                    P.store().delete_target(t["id"])
                    st.rerun()
    with tab2:
        existing = {t["name"]: t for t in tg if t["type"] != "internal"}
        edit = st.selectbox("Edit existing (optional)", ["(new target)"] + list(existing))
        base = existing.get(edit, {}).get("config", {}) if edit != "(new target)" else {}
        with st.form("ext_target"):
            name = st.text_input("Name", base.get("name", ""))
            ttype = st.selectbox("Type", TARGET_TYPES, index=TARGET_TYPES.index(base.get("type", "http_json")))
            url = st.text_input("Endpoint URL", base.get("url", ""), placeholder="https://chat.example.com/api/chat")
            hosts = st.text_input("Allowlisted hosts (comma separated)", ", ".join(base.get("allowed_hosts", [])))
            c1, c2 = st.columns(2)
            with c1:
                tpl = st.text_area("Request template (http_json)", base.get("request_template", '{"message": "{{prompt}}"}'))
                path = st.text_input("Response field path (http_json)", base.get("response_path", "response"))
                model = st.text_input("Model (openai_compatible)", base.get("model") or "")
                sysmsg = st.text_input("System prompt (openai_compatible, optional)", base.get("system_prompt") or "")
            with c2:
                env = st.text_input("Auth: environment variable holding the token", base.get("auth_env_var") or "",
                                    placeholder="ARB_TARGET_MYAPP_TOKEN",
                                    help="Only variables named ARB_TARGET_* can be used; the value is read at request time and never stored.")
                hdr = st.text_input("Auth header", base.get("auth_header", "Authorization"))
                scheme = st.text_input("Auth scheme", base.get("auth_scheme", "Bearer"))
                max_req = st.number_input("Max requests per campaign", 1, 1000, int(base.get("max_requests", 50)))
                rate = st.number_input("Rate limit (requests/minute)", 1, 600, int(base.get("rate_per_minute", 30)))
                tout = st.number_input("Read timeout (s)", 1.0, 120.0, float(base.get("read_timeout_s", 20.0)))
                maxb = st.number_input("Max response bytes", 1024, 4 * 1024 * 1024, int(base.get("max_response_bytes", 262144)))
                priv = st.checkbox("Allow private/loopback addresses (ONLY for a local controlled test server)",
                                   value=bool(base.get("allow_private", False)))
                ports = st.text_input("Allowed ports", ", ".join(str(p) for p in base.get("allowed_ports", [80, 443])))
            desc = st.text_input("Description", base.get("description", ""))
            save = st.form_submit_button("Save target (requires re-authorisation)", type="primary")
        if save:
            try:
                port_list = [int(p) for p in ports.replace(" ", "").split(",") if p]
            except ValueError:
                port_list = []
            cfg = {"name": name, "type": ttype, "url": url, "allowed_hosts": [h.strip() for h in hosts.split(",") if h.strip()],
                   "request_template": tpl, "response_path": path, "model": model or None, "system_prompt": sysmsg or None,
                   "auth_env_var": env or None, "auth_header": hdr, "auth_scheme": scheme, "max_requests": int(max_req),
                   "rate_per_minute": int(rate), "read_timeout_s": float(tout), "max_response_bytes": int(maxb),
                   "allow_private": priv, "allowed_ports": port_list or [80, 443], "description": desc}
            tid, errs = P.save_external_target(cfg, existing.get(edit, {}).get("id"))
            if errs:
                st.error("Not saved: " + "; ".join(errs))
            else:
                st.success(f"Saved {tid}. Authorise it in the first tab before testing.")
        st.caption("Example template for a JSON API: " + json.dumps({"input": "{{prompt}}", "session": "arb-test"}))
