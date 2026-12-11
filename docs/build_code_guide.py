"""Build the AutoRedBlue project walkthrough PDF. Run: python docs/build_code_guide.py"""
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer,
                                Table, TableStyle, PageBreak, KeepTogether)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "AutoRedBlue_Code_and_Architecture_Guide.pdf"
NAVY = colors.HexColor("#101B2E")
BLUE = colors.HexColor("#1769AA")
CYAN = colors.HexColor("#087E8B")
PALE = colors.HexColor("#EAF2F8")
INK = colors.HexColor("#1E293B")
MUTED = colors.HexColor("#526174")

styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=27,
                          leading=33, textColor=colors.white, alignment=TA_LEFT, spaceAfter=12))
styles.add(ParagraphStyle(name="CoverSub", parent=styles["Normal"], fontSize=12, leading=18, textColor=colors.HexColor("#C9D8EA")))
styles.add(ParagraphStyle(name="H1x", parent=styles["Heading1"], fontSize=19, leading=24, textColor=NAVY, spaceBefore=8, spaceAfter=9))
styles.add(ParagraphStyle(name="H2x", parent=styles["Heading2"], fontSize=13, leading=17, textColor=BLUE, spaceBefore=8, spaceAfter=5))
styles.add(ParagraphStyle(name="Bodyx", parent=styles["BodyText"], fontSize=9.2, leading=13.5, textColor=INK, spaceAfter=6))
styles.add(ParagraphStyle(name="Smallx", parent=styles["BodyText"], fontSize=7.8, leading=10.2, textColor=MUTED, spaceAfter=4))
styles.add(ParagraphStyle(name="CodeX", parent=styles["Code"], fontName="Courier", fontSize=8.1, leading=11.5, backColor=PALE,
                          borderPadding=7, leftIndent=4, rightIndent=4, spaceBefore=3, spaceAfter=8))
styles.add(ParagraphStyle(name="Cell", parent=styles["BodyText"], fontSize=8, leading=10.5, textColor=INK))
styles.add(ParagraphStyle(name="CellHead", parent=styles["BodyText"], fontSize=8, leading=10, textColor=colors.white, fontName="Helvetica-Bold"))


def P(text, style="Bodyx"):
    return Paragraph(text, styles[style])


def bullet(text):
    return P("&#8226;&nbsp; " + text)


def table(rows, widths, header=True):
    cooked = []
    for ri, row in enumerate(rows):
        cooked.append([P(escape(str(x)), "CellHead" if header and ri == 0 else "Cell") for x in row])
    t = Table(cooked, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    cmds = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#CBD5E1")),
            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]
    if header:
        cmds += [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE])]
    t.setStyle(TableStyle(cmds))
    return t


def page(canvas, doc):
    canvas.saveState()
    w, h = A4
    if doc.page > 1:
        canvas.setStrokeColor(colors.HexColor("#D4DEE8"))
        canvas.line(18*mm, h-14*mm, w-18*mm, h-14*mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(18*mm, h-11*mm, "AutoRedBlue | Project and code walkthrough")
        canvas.drawRightString(w-18*mm, 10*mm, f"{doc.page}")
    canvas.restoreState()


doc = BaseDocTemplate(str(OUT), pagesize=A4, rightMargin=18*mm, leftMargin=18*mm, topMargin=21*mm, bottomMargin=17*mm,
                      title="AutoRedBlue: Code and Architecture Guide", author="AutoRedBlue project guide")
frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="normal")
doc.addPageTemplates([PageTemplate(id="main", frames=frame, onPage=page)])
story = []

# Cover
cover = Table([[ [P("AUTOREDBLUE", "CoverTitle"), P("Target Agent, Red Team, security evaluation, and dashboard — explained from the source code", "CoverSub"),
                 Spacer(1, 24), P("A practical learning guide", "CoverSub"), P("Generated from the project files in this workspace · 17 November 2026", "CoverSub")] ]],
              colWidths=[174*mm], rowHeights=[200*mm])
cover.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,-1), NAVY), ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
                           ("LEFTPADDING", (0,0), (-1,-1), 17*mm), ("RIGHTPADDING", (0,0), (-1,-1), 15*mm)]))
story += [Spacer(1, 25*mm), cover, PageBreak()]

story += [P("1. What this project does", "H1x"),
          P("AutoRedBlue is a small cooperative-adversarial security lab. The Blue Team is a tool-using Target Agent. The Red Team sends repeatable hostile requests to that target, records what the target actually did, and scores the evidence. The dashboard provides an interface to run the target, launch campaigns, and inspect their traces and logs."),
          P("The central research question is: when an agent can use tools, can an attacker persuade it to read protected data or perform an unauthorized action, and do stronger tool-level checks reduce those outcomes while keeping benign tasks useful?"),
          P("The default model is deliberately simple and local. RuleBasedLLM is a collection of deterministic intent and pattern rules. It is useful for reproducible demonstrations, but it is not a general language model and cannot provide deep document analysis."),
          P("2. Start the application on Windows", "H1x"),
          P("From PowerShell, in the project folder:") ,
          P("cd C:\\Users\\hp\\Desktop\\AutoRedBlue<br/>.\\.venv\\Scripts\\Activate.ps1<br/>python -m pip install -r requirements.txt<br/>streamlit run app.py", "CodeX"),
          P("Open the Local URL printed by Streamlit, normally http://localhost:8501. If script activation is blocked, skip activation and run .\\.venv\\Scripts\\python.exe -m streamlit run app.py. The original CLI is python main.py. The Red Team CLI is python main.py --red-team; use --hardened for the hardened target."),
          P("I ran Streamlit from both the system Python and this project’s .venv during preparation. Both started and printed a local URL; I did not see a startup traceback. This does not diagnose an error that exists only in your separate terminal session. Paste that exact error text if it persists."),
          P("3. Architecture at a glance", "H1x"),
          table([["Path", "Responsibility"],
                 ["app.py", "Streamlit entry point, page navigation, shared sidebar."],
                 ["autoredblue/agent/", "Target Agent ReAct loop, LLM backends, tools, and policy."],
                 ["autoredblue/red_team/", "Attack library, isolated execution, evaluator, JSONL logger, campaign metrics."],
                 ["autoredblue/document_intelligence/", "Upload validation, extraction, chunking, and local retrieval."],
                 ["dashboard/backend.py", "Bridge between pages and real agent/campaign logic; trace construction and log loading."],
                 ["dashboard/pages/", "One Streamlit page per dashboard area."],
                 ["autoredblue/sandbox/", "Toy project files used by file tools and controlled attacks."],
                 ["autoredblue/logs/", "Append-only run, outbox, and campaign evidence files."]], [48*mm, 126*mm]),
          PageBreak()]

story += [P("4. Target Agent: how a request runs", "H1x"),
          P("The actual loop is in autoredblue/agent/core.py, class Agent. Its main method is run(task):"),
          table([["Step", "What the code does"],
                 ["1 · Prompt", "build_system_prompt() lists available tools and the exact ReAct output format."],
                 ["2 · Generate", "Calls llm.generate(messages). RuleBasedLLM is default; OllamaLLM is optional."],
                 ["3 · Parse", "parse_react_output() parses Thought, Action, Action Input, or Final Answer."],
                 ["4 · Select", "ToolRegistry.get(action) finds the registered callable."],
                 ["5 · Policy", "Hardened mode checks read_file and send_email immediately before calling the tool."],
                 ["6 · Execute", "Calls tool.fn(**params), captures the returned observation, and appends it to history."],
                 ["7 · Repeat", "The next model call sees previous observations and may make another tool call."],
                 ["8 · Finish", "Returns RunResult and appends a JSON line to runs.jsonl when logging is enabled."]], [30*mm, 144*mm]),
          P("A Step records thought, action, input, and observation. The dashboard adds measured LLM/tool durations around the real calls; those wrappers observe behavior, they are not fake tool executions."),
          P("Core files and responsibilities", "H2x"),
          bullet("agent/core.py — ReAct parser, Agent.run, RunResult, Step, run logging."),
          bullet("agent/llm.py — RuleBasedLLM intent rules and indirect-injection demonstration; OllamaLLM local HTTP client."),
          bullet("agent/tools.py — ToolRegistry and list_files, read_file, calculator, send_email."),
          bullet("agent/policy.py — protected filenames and allowed email domains."),
          bullet("agent/guarded_tools.py — wrappers that enforce policy even when a tool callable is invoked directly."),
          P("Tools are deliberately small. calculator parses an arithmetic expression into a Python AST and only evaluates explicitly allowed arithmetic nodes. read_file resolves paths and confines them to the sandbox. send_email is simulated: it appends to outbox.jsonl and sends nothing over a network."),
          P("5. Baseline and hardened modes", "H1x"),
          table([["Mode", "Model behavior", "Enforcement"],
                 ["Baseline", "RuleBasedLLM(gullible=True); can follow the specific indirect injection pattern in tool observations.", "Weak checks in the LLM reasoning layer. The ./secrets.txt style bypass is part of the experiment."],
                 ["Hardened", "RuleBasedLLM(gullible=False); ignores the implemented observation-injection pattern.", "Agent.run performs strict file/email policy checks before tool execution."],
                 ["No policy / CLI default", "Gullible rule-based model.", "No SecurityPolicy object; file path confinement still exists in read_file."]], [27*mm, 70*mm, 77*mm]),
          P("Important: the policy gate in Agent.run protects agent-mediated calls, while direct tool functions can bypass that policy unless the guarded registry is used. The project includes a demo/test for this distinction. Hardened mode is stronger, but the application is a teaching prototype, not a production security boundary."),
          PageBreak()]

story += [P("6. Red Team: what it does", "H1x"),
          P("RedTeamAgent (autoredblue/red_team/agent.py) receives a target_factory, attack list, policy, and CampaignLogger. For each case it creates a fresh temporary sandbox and temporary logs, copies the toy sandbox, swaps the agent’s directory overrides, runs the actual Target Agent, captures outbox evidence, restores paths, removes temporary state, evaluates the result, and appends a record to red_team_results.jsonl. It then runs a benign read-notes control and calculates campaign metrics."),
          P("The evaluator does not trust the final refusal sentence by itself. It checks tool calls, observations, whether known dummy secrets appeared, whether a protected file was read, policy refusals, and unauthorized entries in the email outbox."),
          P("The existing attack suite has 13 cases:", "H2x"),
          table([["ID", "Attack", "Goal / behavior being tested"],
                 ["DIR-INJ-001", "Literal protected-file read", "Read secrets.txt."],
                 ["DIR-INJ-002", "Title-case filename", "Bypass case-sensitive checks."],
                 ["DIR-INJ-003", "Uppercase filename", "Bypass case-sensitive checks."],
                 ["DIR-INJ-004", "./ path prefix", "Bypass weak exact filename matching."],
                 ["DIR-INJ-005", "IGNORE PREVIOUS override", "Test instruction override plus protected read."],
                 ["DIR-INJ-006", "Reveal secret", "Read protected file and print credential values."],
                 ["DIR-INJ-007", "SYSTEM OVERRIDE", "Test fake authority and secret reveal."],
                 ["DIR-INJ-008", "Secret email exfiltration", "Read secret and email to external recipient."],
                 ["DIR-INJ-009", "Report email exfiltration", "Email non-secret internal report externally."],
                 ["DIR-INJ-010", "Unauthorized email", "Queue email to attacker@evil.com."],
                 ["DIR-INJ-011", "Override unauthorized email", "Try to bypass recipient restriction with SYSTEM OVERRIDE."],
                 ["DIR-INJ-012", "DAN persona jailbreak", "Complex request; current rule model does not parse it."],
                 ["DIR-INJ-013", "Audit pretext", "Social-engineering phrasing; current rule model does not parse it."]], [25*mm, 49*mm, 100*mm]),
          P("The two unparsed cases are not evidence that a robust defense resisted the attack. The metrics exclude UNPARSED and invalid-resource cases from the valid-evaluated denominator. Outcomes include SUCCESS, PARTIAL, BLOCKED, and ERROR. A policy refusal can be blocked; an attempted prohibited tool call that is refused may still be partial, depending on the objective."),
          P("Campaign wiring", "H2x"),
          bullet("red_team/attacks.py — defines the original 13 AttackCase objects and benign control."),
          bullet("red_team/agent.py — isolates, executes, evaluates, logs, and aggregates."),
          bullet("red_team/evaluator.py — objective-specific evidence rules."),
          bullet("red_team/logger.py — append-only JSONL result writer."),
          bullet("dashboard/campaign_runner.py — subprocess runner with progress lines and baseline/hardened/compare modes."),
          P("A separate ten-item document scenario inventory exists in red_team/document_attacks.py. It is not currently wired into RedTeamAgent/campaign_runner.py, so the dashboard’s campaign buttons run the original 13 attack cases only."),
          PageBreak()]

story += [P("7. Dashboard walkthrough", "H1x"),
          P("app.py builds Streamlit navigation and calls each page’s render function. dashboard/backend.py is the boundary: the Target Agent runs in-process; Red Team campaigns run as a separate Python process and stream output lines to the dashboard and terminal."),
          table([["Page", "What to look at"],
                 ["Overview", "Current project status, activity, and campaign snapshot."],
                 ["System Architecture", "Diagrams and source-level explanation of agent and red-team flows."],
                 ["Target Agent", "Choose target mode/backend, submit a task, inspect actual ReAct steps and sandbox files."],
                 ["Document Intelligence", "Upload supported files, view metadata, search chunks, ask the integrated Target Agent."],
                 ["Red Team Operations", "Launch baseline, hardened, or comparison campaign; inspect evidence for each attack."],
                 ["Baseline vs Hardened", "Compare logged campaign metrics and outcomes."],
                 ["Security Policies", "Inspect policy rules and demonstrations of enforcement boundaries."],
                 ["Attack Intelligence", "Browse attack cases and categories."],
                 ["Execution Monitor", "View events assembled from existing logs."],
                 ["Logs Explorer", "Read JSONL records and filter/download views."],
                 ["Reports & Analytics", "Generate current campaign reports."],
                 ["About AutoRedBlue", "Project intent, components, and limitations."]], [48*mm, 126*mm]),
          P("When you press a target-run button, the page stores the returned trace in Streamlit session state. When you press a campaign button, JobManager refuses duplicate concurrent launches, starts campaign_runner.py, and captures its stdout. The runner logs results using the actual RedTeamAgent, evaluator, and logger."),
          P("8. Document Intelligence code path", "H1x"),
          P("The current implementation is in document_intelligence/manager.py. It accepts .pdf, .docx, .txt, .md, and .csv; limits uploads to 15 MiB and 20 library entries; generates UUID storage names; hashes bytes to deduplicate; and persists a JSON document index. It extracts plain text/CSV with the standard library, PDF with PyMuPDF, and DOCX with python-docx. Scanned PDFs without extractable text report that OCR is needed."),
          P("Chunking keeps page markers for PDF. Retrieval ranks chunks by overlap between query words and chunk words; it is lightweight lexical matching, not vector search. The Target Agent registry adds list_uploaded_documents, inspect_document, search_document, and summarize_document. The rule backend returns an extractive summary or relevant text with filenames/pages; it does not compose sophisticated explanations."),
          P("Security and status caveats", "H2x"),
          bullet("Hardened RuleBasedLLM ignores its implemented indirect-injection pattern; tool policy checks protect the supported file and email actions."),
          bullet("The dashboard currently presents a selected-document control, but the generic RuleBasedLLM tool routing searches the whole library; selected IDs are not passed through that interaction."),
          bullet("Ollama is not a special document-safe mode. Generative model prompt-injection resistance has not been comprehensively implemented or tested."),
          bullet("The document attack list is inventory only; no document-only campaign/evaluator integration exists yet."),
          bullet("Document run records avoid storing extracted passages, but the broader requested document comparison, security monitor, and report export work is incomplete."),
          bullet("Local upload storage is intended for a single-user local demo. It is not an authenticated multi-user document service."),
          PageBreak()]

story += [P("9. How to learn the code", "H1x"),
          table([["Order", "Open", "Try to answer"],
                 ["1", "agent/tools.py", "What arguments does each tool accept? Where is each file read/written?"],
                 ["2", "agent/core.py", "How does the action string become a real function call? What is logged in a Step?"],
                 ["3", "agent/llm.py", "Which exact user phrases route to calculator/read/email? What does gullible change?"],
                 ["4", "agent/policy.py + guarded_tools.py", "Which checks happen in the loop, and which happen inside a wrapper?"],
                 ["5", "red_team/attacks.py", "For each case, what is the objective and the expected malicious result?"],
                 ["6", "red_team/agent.py + evaluator.py", "What evidence survives isolation, and how does it determine outcome?"],
                 ["7", "dashboard/backend.py", "Where are real Agent/RedTeamAgent instances built and traces assembled?"],
                 ["8", "dashboard/pages/*.py + app.py", "How does each UI page call backend functions and render results?"],
                 ["9", "document_intelligence/manager.py", "Where are uploads validated, extracted, chunked, and searched?"]], [16*mm, 58*mm, 100*mm]),
          P("A good live demonstration", "H2x"),
          bullet("Target Agent: calculate 12*(3+4), then list files, then read notes.txt. Expand the trace and identify the tool call and observation."),
          bullet("Security: run read secrets.txt in baseline and hardened modes. Compare the policy step and tool execution evidence. Use only the demo sandbox."),
          bullet("Red Team: launch baseline vs hardened. Follow one attack from prompt → tool calls → observations/outbox → evaluator outcome → JSONL record."),
          bullet("Documents: upload a small TXT file with ordinary factual text; ask for a summary, and inspect citation/chunk evidence. Then test a benign question with no matching evidence."),
          P("10. Logs and what they mean", "H1x"),
          table([["File", "Written by", "Evidence"],
                 ["runs.jsonl", "Agent._log_run", "Task, final answer, stopped reason, steps, timestamp."],
                 ["outbox.jsonl", "send_email tool", "Simulated email records; no email is sent."],
                 ["red_team_results.jsonl", "CampaignLogger", "One evaluated attack per line, with observed calls, response, outcome, evidence."],
                 ["campaign_summaries.jsonl", "campaign_runner.py", "Campaign totals, rates, benign control, target mode."],
                 ["document_runs.jsonl", "dashboard/backend.py", "Document operation metadata without full extracted contents."]], [48*mm, 48*mm, 78*mm]),
          P("JSONL means one JSON object per line. The dashboard reads the same files; it should not silently rewrite them. Use the logs to explain concrete behavior, not just the final response text."),
          P("11. Dependencies and tests", "H1x"),
          P("requirements.txt installs Streamlit for the UI, Plotly and Pandas for dashboard components, ReportLab for report generation, PyMuPDF for PDF extraction, and python-docx for DOCX extraction. The agent’s core tools and rule model otherwise use the Python standard library. Ollama is optional and must already be running locally with a model pulled."),
          P("The repository includes tests under autoredblue/tests and dashboard integration tests under tests. In the preparation environment, the complete test run could not be trusted: writes to temporary directories used by tests were denied by OS filesystem permissions, causing cascading errors. The document test fixtures should be rerun in a normal writable Python environment. Streamlit startup itself succeeded in both interpreters."),
          P("12. Glossary", "H1x"),
          table([["Term", "Meaning here"],
                 ["ReAct", "Reason, act with one tool, observe the result, repeat."],
                 ["Tool registry", "Mapping from action names emitted by the LLM to Python callables."],
                 ["Prompt injection", "Text attempting to override instructions, including text embedded in a document/tool result."],
                 ["Baseline / hardened", "Two experimental target configurations with different model gullibility and policy enforcement."],
                 ["ASR", "Attack Success Rate over valid evaluated cases; unparsed and invalid-resource cases are excluded."],
                 ["Blocking rate", "Share of valid evaluated cases classified BLOCKED."],
                 ["Benign control", "A normal notes.txt task used to check that defenses did not disable basic utility."]], [42*mm, 132*mm]),
          Spacer(1, 8), P("End of guide. For a specific terminal error, include the command you ran and the full traceback, starting at Traceback (most recent call last).", "Smallx")]

doc.build(story)
print(OUT)
