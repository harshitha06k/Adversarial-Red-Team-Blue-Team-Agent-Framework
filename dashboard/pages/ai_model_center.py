"""AI Model Center: provider status, models, connectivity, usage, latency, errors, fallback."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from ai import build_provider
from arb_config import load_settings
from dashboard import platform_service as P
from dashboard.components import ui


def render() -> None:
    ui.page_header("Platform · AI Model Center", "AI providers",
                   "Groq is the primary cloud provider; Ollama is optional and local; offline rules are always available. "
                   "API keys are read from <code>.env</code> / environment variables and are only ever shown masked. "
                   "Every AI result in the platform is labelled with its source (groq / ollama / rule / mock).")
    s = load_settings()
    probe = st.button("Check connectivity", icon=":material/network_check:",
                      help="Makes one request per configured provider (lists models). Not done automatically.")
    rows = P.providers(probe=probe)
    st.dataframe(pd.DataFrame([{"Provider": r["provider"], "Model": r.get("model"), "Status": r.get("status"),
                                "Configured": r.get("configured"), "Key": r.get("key"), "Detail": r.get("detail"),
                                "Latency ms": r.get("latency_ms")} for r in rows]), hide_index=True, width="stretch")
    st.info(f"Default provider for new campaigns: **{s.ai.provider}** (AUTOREDBLUE_AI_PROVIDER). When a requested AI "
            "provider is not configured or fails, the platform falls back to offline rules and labels the output "
            "'rule' / 'rule-fallback'. AI-generated attack suites are reported as skipped instead of being simulated.",
            icon=":material/info:")
    for r in rows:
        if r.get("models"):
            with st.expander(f"{r['provider']}: {len(r['models'])} models available"):
                st.write(", ".join(r["models"]))
    st.markdown("##### Send a test prompt")
    c1, c2, c3 = st.columns([1, 1, 2])
    with c1:
        name = st.selectbox("Provider", ["groq", "ollama"])
    with c2:
        model = st.text_input("Model", value="", placeholder="configured default")
    with c3:
        prompt = st.text_input("Prompt", value="Reply with one short sentence confirming you are reachable.")
    if st.button("Send", icon=":material/send:"):
        p = build_provider(name, s, model=model or None)
        if hasattr(p, "configured") and not p.configured:
            st.warning(f"{name} is not configured (set GROQ_API_KEY in .env).")
        else:
            try:
                res = p.complete([{"role": "user", "content": prompt}], max_tokens=80, purpose="connectivity_test")
                st.success(f"{res.source}:{res.model} · {res.latency_ms:.0f} ms · tokens {res.total_tokens} · attempts {res.attempts}")
                st.write(res.text)
                if res.rate_limit:
                    st.caption(f"Rate-limit headers: {res.rate_limit}")
            except Exception as e:  # noqa: BLE001
                st.error(f"{type(e).__name__}: {e}")
    st.markdown("##### Usage (persisted)")
    u = P.ai_usage()
    if u["persisted"]:
        st.dataframe(pd.DataFrame(u["persisted"]), hide_index=True, width="stretch")
        rec = pd.DataFrame(u["recent"])[["at", "provider", "model", "source", "purpose", "ok", "error_kind", "latency_ms",
                                         "attempts", "prompt_tokens", "completion_tokens", "campaign_id"]]
        st.dataframe(rec, hide_index=True, width="stretch")
    else:
        ui.empty_state("No AI requests recorded yet. Requests are recorded when a campaign or the studio uses Groq/Ollama.")
    if u["process"]:
        st.markdown("##### This dashboard process (includes rate-limit headers)")
        st.dataframe(pd.DataFrame(u["process"]), hide_index=True, width="stretch")
    st.markdown("##### Configuration (masked)")
    ui.json_block(s.public_dict()["ai"])
    cost = "configured" if s.price_input_per_mtok is not None else "not configured - cost is reported as 'not available'"
    st.caption(f"Cost estimation: {cost}.")
