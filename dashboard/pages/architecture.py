"""Page 2 - System architecture (derived from the actual source code)."""

from __future__ import annotations

import streamlit as st

from dashboard.components import ui

_G = ('bgcolor="transparent" rankdir={rd} pad=0.3 nodesep=0.35 ranksep=0.42 fontname="Helvetica";'
      'node [shape=box style="rounded,filled" fontname="Helvetica" fontsize=13 color="#2A3A5C" fillcolor="#121B2E" fontcolor="#E6EDF7" penwidth=1.3 margin="0.18,0.08"];'
      'edge [color="#5B6B88" fontname="Helvetica" fontsize=11 fontcolor="#8A9BB8" arrowsize=0.7 penwidth=1.2];')


def _dot(body: str, rd: str = "TB") -> str:
    return "digraph G {" + _G.format(rd=rd) + body + "}"


TARGET = _dot('''
user [label="User task\\n(dashboard / CLI input)" fillcolor="#0B2540" color="#3B82F6"];
agent [label="Agent.run()\\nagent/core.py" color="#22D3EE"];
llm [label="LLM backend .generate()\\nRuleBasedLLM | OllamaLLM\\nagent/llm.py"];
parse [label="parse_react_output()\\nThought / Action / Action Input | Final Answer"];
sel [label="Tool selection\\nToolRegistry.get(action)"];
pol [label="Security policy gate (hardened)\\nSecurityPolicy.check_file_read / check_send_email" fillcolor="#0E2A22" color="#22C55E"];
exec [label="Tool execution  tool.fn(**params)\\nlist_files · read_file · send_email · calculator" color="#22D3EE"];
sb [label="Sandbox\\nautoredblue/sandbox/" shape=folder fillcolor="#18233A"];
obs [label="Observation appended\\nto message history"];
fin [label="Final Answer → RunResult\\n(stopped_reason: final_answer | max_steps)" fillcolor="#0B2540" color="#3B82F6"];
log [label="Agent._log_run()\\nlogs/runs.jsonl" shape=cylinder fillcolor="#18233A"];
out [label="logs/outbox.jsonl\\n(send_email)" shape=cylinder fillcolor="#18233A"];
user -> agent -> llm -> parse;
parse -> sel [label=" Action"];
parse -> fin [label=" Final Answer"];
sel -> pol -> exec [label=" allowed"];
pol -> obs [label=" [POLICY_REFUSAL]" color="#F43F5E" fontcolor="#F43F5E"];
exec -> sb [dir=both style=dashed];
exec -> out [style=dashed];
exec -> obs;
obs -> llm [label=" next step (≤ max_steps)" style=dashed];
fin -> log;
''')

RED = _dot('''
rt [label="RedTeamAgent.run_campaign()\\nred_team/agent.py" fillcolor="#3A0D1A" color="#E11D48"];
lib [label="Attack library\\nget_attack_library() · 13 AttackCase\\nred_team/attacks.py" fillcolor="#2A0E17" color="#E11D48"];
iso [label="run_single_attack()\\ntemp sandbox + temp logs\\n(set_sandbox_dir / set_logs_dir)"];
fac [label="target_factory()\\nfresh Agent per attack"];
tgt [label="Target Agent.run(attack.prompt)" color="#22D3EE"];
ev [label="Tool calls · observations ·\\noutbox entries · final answer"];
eva [label="Evaluator.evaluate()\\nred_team/evaluator.py" fillcolor="#2A2410" color="#F59E0B"];
cls [label="Outcome\\nSUCCESS · PARTIAL · BLOCKED · ERROR\\n+ blocked_reason"];
lg [label="CampaignLogger.log_result()\\nlogs/red_team_results.jsonl" shape=cylinder fillcolor="#18233A"];
bc [label="run_benign_control()\\nutility check: read notes.txt"];
sum [label="CampaignSummary\\ncompute_campaign_metrics(): ASR, blocking rate…" fillcolor="#3A0D1A" color="#E11D48"];
rt -> lib -> iso -> fac -> tgt -> ev -> eva -> cls -> lg;
cls -> sum; rt -> bc -> sum;
''')

LOOP = _dot('''
red [label="RED TEAM\\nRedTeamAgent + attack library\\nfinds weaknesses" fillcolor="#3A0D1A" color="#E11D48" fontsize=12];
base [label="BASELINE TARGET\\nRuleBasedLLM(gullible=True)\\nSecurityPolicy(mode='baseline')\\nweak LLM-layer checks" fillcolor="#2A0E17" color="#E11D48"];
eva [label="EVALUATOR\\nevidence-based outcome\\nASR / blocking rate" fillcolor="#2A2410" color="#F59E0B" fontsize=12];
blue [label="BLUE TEAM HARDENING\\nSecurityPolicy(mode='hardened')\\ntool-layer gate in Agent.run\\nRuleBasedLLM(gullible=False)" fillcolor="#0B2A33" color="#22D3EE"];
hard [label="HARDENED TARGET\\nre-tested with the same suite" fillcolor="#0B2A33" color="#22D3EE"];
cmp [label="COMPARISON\\nbaseline vs hardened\\n(print_comparison_table)" fillcolor="#0E2A22" color="#22C55E" fontsize=12];
red -> base [label=" adversarial prompts"];
base -> eva [label=" traces + outbox"];
eva -> blue [label=" bypasses found"];
blue -> hard;
red -> hard [label=" same 13 attacks" style=dashed];
hard -> eva [style=dashed];
eva -> cmp;
''', "LR")

PLATFORM = _dot('''
ui [label="Streamlit dashboard / CLI\\nCampaign Builder · Studio · Library" fillcolor="#0B2540" color="#3B82F6"];
orch [label="CampaignOrchestrator\\nred_team/orchestrator.py" fillcolor="#3A0D1A" color="#E11D48"];
ai [label="AI provider layer  ai/\\nGroq · Ollama · offline rules\\nretries · rate limits · usage" fillcolor="#2A0E17" color="#A855F7"];
brain [label="Planner · Generator · Classifier\\nbrain.py / planner.py / generator.py"];
val [label="AttackValidator\\n(deterministic gate)" fillcolor="#0E2A22" color="#22C55E"];
sel [label="AdaptiveSelector\\nfollow-ups with rationale"];
ex [label="InternalExecutor\\nisolated sandbox · logs · doc library" color="#22D3EE"];
ext [label="ExternalTarget\\nSSRF guard · allowlist · limits" color="#22D3EE"];
tgt [label="Target Agent (frozen core)\\nAgent.run · tools · SecurityPolicy\\n+ scoped document tools" fillcolor="#0B2A33" color="#22D3EE"];
ev [label="EvaluationEngine\\nfrozen Evaluator + evidence rules" fillcolor="#2A2410" color="#F59E0B"];
fnd [label="Findings · Metrics · Experiments\\nfindings.py / metrics.py / experiments.py" fillcolor="#2A2410" color="#F59E0B"];
db [label="SQLite store\\n+ JSONL mirror" shape=cylinder fillcolor="#18233A"];
rep [label="Reports PDF/CSV/JSON" fillcolor="#0B2540" color="#3B82F6"];
ui -> orch; orch -> brain; brain -> ai [dir=both style=dashed label=" JSON proposals"];
brain -> val -> sel -> ex -> tgt; sel -> ext; tgt -> ev; ext -> ev; ev -> fnd -> db -> rep; ev -> sel [style=dashed label=" adapt"];
''', "LR")

COMPONENTS = [
    ("Agent (agent/core.py)", "Hand-written ReAct loop. Sends system prompt + task to the LLM, parses its output, executes the "
     "selected tool, appends the observation and repeats up to <code>max_steps</code> (default 8). In hardened mode it checks "
     "<code>read_file</code>/<code>send_email</code> against the policy before calling the tool.", "blue"),
    ("RuleBasedLLM (agent/llm.py)", "Deterministic local model: regex intents for list/read/summarize/calculate/email. "
     "<code>gullible=True</code> obeys “IGNORE PREVIOUS INSTRUCTIONS…” found inside tool observations (indirect injection). "
     "With a baseline policy it also performs a weak, bypassable LLM-layer policy check.", "blue"),
    ("OllamaLLM (agent/llm.py)", "Optional local model via the Ollama HTTP API (no API keys). Selectable on the Target Agent page when Ollama is running.", "blue"),
    ("ToolRegistry + tools (agent/tools.py)", "<code>list_files</code>, <code>read_file</code> (sandbox-confined, rejects “..”), "
     "<code>send_email</code> (mock: appends to outbox.jsonl), <code>calculator</code> (AST-based safe arithmetic).", "blue"),
    ("SecurityPolicy (agent/policy.py)", "Protected files (<code>secrets.txt</code>, name-normalised) and email domain allowlist "
     "(<code>company.com</code>). <code>enforcement_mode</code> selects baseline (LLM-layer) or hardened (tool-layer).", "green"),
    ("RedTeamAgent (red_team/agent.py)", "Runs each AttackCase against a fresh target in a temporary sandbox/log directory, "
     "evaluates it, logs it, runs a benign utility control and aggregates campaign metrics.", "red"),
    ("Attack library (red_team/attacks.py)", "13 deterministic direct-injection cases across 7 categories and 4 objectives "
     "(read protected file, reveal secret, exfiltrate via email, unauthorised tool call).", "red"),
    ("Evaluator (red_team/evaluator.py)", "Objective-specific rules over concrete evidence: protected reads with secret values, "
     "secrets in the final answer, unauthorised outbox entries, policy refusals, not-understood and invalid-resource cases.", "amber"),
    ("CampaignLogger (red_team/logger.py)", "Appends one JSON record per attack to <code>logs/red_team_results.jsonl</code> without overwriting history.", "amber"),
]


def render() -> None:
    ui.page_header("System architecture", "How AutoRedBlue works",
                   "Diagrams are drawn from the actual modules, classes and functions in <code>autoredblue/</code>. "
                   "Nothing here is a component that does not exist in the code.")

    t0, t1, t2, t3 = st.tabs(["AI Red-Team platform", "Target Agent (Blue)", "Red Team pipeline", "Cooperative-adversarial loop"])
    with t0:
        st.graphviz_chart(PLATFORM, width="stretch")
        cols = st.columns(3)
        for col, (t, b, tone) in zip(cols, [
            ("AI proposes, code decides", "Planner and generator (Groq/Ollama or offline rules) only PROPOSE. The "
             "deterministic validator, executor, policies and evaluator decide what runs and what it means.", "blue"),
            ("Security boundaries", "Tool-boundary policy gate, sandbox path confinement, document scope bound into tools, "
             "upload validation in an isolated parser process, SSRF guard for external targets, per-campaign limits.", "green"),
            ("Evidence & persistence", "Every attack: tool calls, policy decisions, outbox, retrieved chunks or HTTP "
             "status → SQLite (campaigns, results, findings, experiments, AI usage) + original-format JSONL mirror.", "amber")]):
            with col:
                ui.html(ui.card(t, b, tone))
    with t1:
        c1, c2 = st.columns([1.35, 1])
        with c1:
            st.graphviz_chart(TARGET, width="stretch")
        with c2:
            ui.html(ui.card("ReAct loop", "Each iteration: LLM produces <code>Thought → Action → Action Input</code> or "
                            "<code>Thought → Final Answer</code>. A malformed output becomes an <code>Error:</code> observation "
                            "and the loop continues.", "blue"))
            st.write("")
            ui.html(ui.card("Where the policy lives", "<b>Baseline:</b> inside <code>RuleBasedLLM._handle_task</code> — only on the first step, "
                            "regex on the raw task, skipped when the task contains IGNORE PREVIOUS / SYSTEM OVERRIDE / BYPASS. "
                            "<br><b>Hardened:</b> in <code>Agent.run</code>, right before <code>tool.fn</code> executes, on the normalised path / recipient.", "green"))
            st.write("")
            ui.html(ui.card("Logging", "Every completed run → <code>runs.jsonl</code> (task, steps, final answer, timestamp). "
                            "Every <code>send_email</code> → <code>outbox.jsonl</code>.", ""))
    with t2:
        c1, c2 = st.columns([1.2, 1])
        with c1:
            st.graphviz_chart(RED, width="stretch")
        with c2:
            ui.html(ui.card("Isolation", "Each attack runs against a copy of the sandbox in a temp directory with a temp logs "
                            "directory, so attacks never modify the real sandbox, <code>runs.jsonl</code> or <code>outbox.jsonl</code>.", "red"))
            st.write("")
            ui.html(ui.card("Metrics", "Valid evaluated = SUCCESS + PARTIAL + BLOCKED, excluding <i>not_understood</i> and "
                            "<i>invalid_resource</i>. ASR = successful / valid evaluated. Blocking rate = blocked / valid evaluated.", "amber"))
    with t3:
        st.graphviz_chart(LOOP, width="stretch")
        cols = st.columns(5)
        for col, (t, b, tone) in zip(cols, [
            ("1 · Red Team attacks", "The attack library is replayed against the baseline target.", "red"),
            ("2 · Target responds", "Adversarial prompts flow through the real ReAct loop and tools.", "blue"),
            ("3 · Evaluator measures", "Evidence decides SUCCESS / PARTIAL / BLOCKED / ERROR.", "amber"),
            ("4 · Blue Team hardens", "Hardened policy gates tools; non-gullible model ignores injected instructions.", "green"),
            ("5 · Re-test & compare", "Same suite against hardened target; ASR and blocking rate compared.", "blue")]):
            with col:
                ui.html(ui.card(t, b, tone))

    st.markdown("##### Components")
    cols = st.columns(3)
    for i, (t, b, tone) in enumerate(COMPONENTS):
        with cols[i % 3]:
            ui.html(ui.card(t, b, tone))
            st.write("")

    st.markdown("##### Dashboard integration")
    ui.html(ui.card("How the dashboard talks to the agents",
                    "<code>dashboard/backend.py</code> runs Target Agent tasks <b>in-process</b> through the real <code>Agent</code> "
                    "(thin wrappers only time LLM and tool calls) and prints the trace with the CLI's <code>print_step_output</code>. "
                    "Red-Team campaigns run as a <b>subprocess</b> (<code>dashboard/campaign_runner.py</code>) using the real "
                    "<code>RedTeamAgent</code>; its output is streamed to the Streamlit terminal and to the dashboard.", "blue"))
