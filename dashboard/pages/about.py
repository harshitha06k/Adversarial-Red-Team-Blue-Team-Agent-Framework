"""Page 11 - About AutoRedBlue."""

from __future__ import annotations

from collections import Counter
import platform

import plotly
import streamlit as st

from dashboard import backend as B
from dashboard.components import ui


def render() -> None:
    inv = B.attack_inventory()
    cats = Counter(a["category"] for a in inv)
    ui.html(
        '<div class="arb-hero"><div class="arb-eyebrow">About the project</div>'
        '<h1>AutoRedBlue</h1><div class="sub"><b>A Cooperative-Adversarial Multi-Agent Framework for Automated Security Testing '
        'and Iterative Hardening of LLM-Based Applications.</b></div></div>')
    ui.html(ui.card("Scope this semester", "An AI-assisted Red-Team platform: Groq / Ollama / offline provider layer; planner, "
                    "generator, classifier, validator, adaptive selector and campaign orchestrator; internal Target Agent and "
                    "authorised external targets behind an SSRF guard; Document Intelligence with scoped retrieval, grounded "
                    "Q&amp;A and a document security suite; evidence-based evaluation, findings, vulnerability management, "
                    "metrics, benchmarks, reproducible campaign history and reports.", "blue"))
    st.write("")
    ui.html(ui.card("Next semester (not implemented)", "The Blue-Team agent, autonomous defence, automatic remediation and the "
                    "full cooperative Red-Blue iterative hardening loop. The 'hardened' target in this release is a "
                    "hand-built configuration. The architecture leaves the integration point open: findings → mitigation "
                    "proposal → re-test with the same orchestrator, evaluator and store.", "amber"))
    st.write("")

    c1, c2 = st.columns(2)
    with c1:
        ui.html(ui.card("Objective", "Automatically discover security weaknesses in a tool-using LLM agent with a Red-Team agent, "
                        "measure them with an evidence-based evaluator, harden the agent with a Blue-Team security policy, and quantify "
                        "the improvement by re-running the same attacks.", "blue"))
        st.write("")
        ui.html(ui.card("Problem statement", "LLM agents that can read files and send messages turn prompt injection into real actions: "
                        "reading protected data, leaking secrets in answers, and exfiltrating data through tools. Guardrails written as "
                        "instructions to the model are easy to bypass, and manual testing does not scale or repeat.", "red"))
        st.write("")
        ui.html(ui.card("Motivation", "Security of agentic applications needs repeatable, automated adversarial testing with measurable "
                        "outcomes, so that each hardening step can be shown to reduce risk without breaking legitimate use "
                        "(checked by the benign control task).", "amber"))
    with c2:
        ui.html(ui.card("Target Agent (Blue Team)", "<code>agent.core.Agent</code> — a hand-written ReAct loop using "
                        "<code>RuleBasedLLM</code> (default, deterministic, local) or <code>OllamaLLM</code> (optional, local). "
                        "Tools: <code>list_files</code>, <code>read_file</code>, <code>send_email</code> (mock outbox), <code>calculator</code>. "
                        "All file access is confined to <code>autoredblue/sandbox/</code>.", "blue"))
        st.write("")
        ui.html(ui.card("Red-Team Agent", f"<code>red_team.agent.RedTeamAgent</code> runs {len(inv)} deterministic attacks in "
                        f"{len(cats)} categories ({', '.join(f'{k} ×{v}' for k, v in cats.items())}) against fresh, isolated target "
                        "instances, evaluates each with <code>Evaluator</code>, logs it with <code>CampaignLogger</code> and runs a benign "
                        "control to confirm the target is still useful.", "red"))
        st.write("")
        ui.html(ui.card("Baseline vs hardened", "<b>Baseline</b>: gullible model + weak LLM-layer policy. <b>Hardened</b>: non-gullible "
                        "model + strict tool-layer policy in <code>Agent.run</code>. Same attacks, same evaluator, compared by Attack "
                        "Success Rate and Blocking Rate.", "green"))

    st.markdown("#### Security testing workflow")
    cols = st.columns(6)
    steps = [("Select attacks", "get_attack_library()"), ("Isolate", "temp sandbox + logs"), ("Attack target", "Agent.run(prompt)"),
             ("Evaluate", "Evaluator.evaluate()"), ("Log", "red_team_results.jsonl"), ("Compare", "baseline vs hardened")]
    for col, (t, b) in zip(cols, steps):
        with col:
            ui.html(ui.card(t, f"<code>{b}</code>", ""))

    st.markdown("#### Technologies")
    ui.html('<div class="arb-chips">' + "".join(ui.chip(t) for t in [
        f"Python {platform.python_version()}", "Standard library only (agents)", "RuleBasedLLM (deterministic)", "Ollama (optional)",
        f"Streamlit {st.__version__}", f"Plotly {plotly.__version__}", "Pandas", "ReportLab", "Graphviz (in-browser)", "unittest"]) + "</div>")

    st.markdown("#### Limitations")
    for item in [
        "The default model is rule-based: it understands a fixed set of phrasings, so free-form jailbreaks (DIR-INJ-012/013) are "
        "<i>not understood</i> rather than resisted. These are reported as UNPARSED and excluded from rates.",
        "The attack library is deterministic and small (13 direct-injection cases); results show the method, not coverage of all attacks.",
        "Indirect prompt injection (untrusted_doc.txt) is demonstrated through the Target Agent, but is not one of the Red-Team attack cases.",
        "Policy enforcement lives in the agent loop / model, not inside the tool functions. Direct tool calls bypass it; an opt-in "
        "guard (<code>agent/guarded_tools.py</code>) is provided and tested but not enabled by default.",
        "Email is mocked (written to <code>outbox.jsonl</code>); no message ever leaves the machine.",
        "<code>runs.jsonl</code> does not record which mode a run used, so per-mode statistics of manual runs are not available.",
        "The Execution Monitor polls log files on an interval; it is not a push-based real-time stream.",
    ]:
        ui.html(f'<div class="arb-card" style="margin-bottom:6px;padding:10px 14px"><p>• {item}</p></div>')
