# Dashboard verification report (final audit)

Checked on 2026-11-29 in two ways:
1. **Automated:** every page rendered with Streamlit AppTest against real campaign data in an isolated database (`tests/test_platform_dashboard.py::TestEveryPageRenders`), plus the app entry.
2. **Manual:** the demo workflow, driven in a browser on a copy of the project (with your historical logs and uploads) so real data was never modified.

## Demo workflow (section 14 of the audit brief)

| Step | Result |
|---|---|
| 1-2 Start app, open dashboard | `streamlit run app.py` (fresh venv); page loads |
| 3 Select internal target | Campaign Builder → "Internal Target Agent - Baseline" |
| 4 Provider / offline fallback | "Offline rules (no AI)" |
| 5-7 Original + AI-generated + document suites | selected; stored config `["manual","document","ai_generated"]` |
| 8 Execute | launched as a subprocess; finished with 32 attacks (+ control), ASR 34.78%, 9 findings (equal to the CLI benchmark) |
| 9 Live progress | progress bar went from pending to 33/33 with streaming engine output; pause, resume and cancel verified earlier on a paced run (partial results kept) |
| 10 Evidence | results explorer: input, response, tool calls, policy decisions, evidence JSON, validation, analysis |
| 11 Vulnerabilities | 29 findings across stored campaigns; filtering; status change to "Confirmed" with a note persisted in `finding_history` |
| 12 Baseline vs Hardened | like-for-like original-13 comparison 36.36% vs 0.00%; page states its scope |
| 13 Metrics | KPI cards and charts from stored metrics |
| 14-15 Report | "Generate PDF" built the report; download button offered; JSON/CSV/findings exports present (bytes verified by tests) |
| AI step without a key | "AI GENERATION SKIPPED" recorded as an event and now shown as a banner; nothing simulated |

## Issues found in the walkthrough and fixed

| Issue | Fix |
|---|---|
| Suite chips unreadable (long labels) | short chips + descriptions below |
| "AI skipped" notice could scroll out of the output box | shown as a warning banner after the run |
| Cancel could target a stale campaign; experiments had no controls | controls only for the running campaign; experiments expose the current arm |
| Cached PDF ignored the redaction/comparison settings | cache keyed by those settings |
| Sidebar ignored engine jobs | now included |
| No way to choose the Target LLM model | field added |

## Other checks

* **Responsive:** at 375 px the layout collapses to the sidebar menu with no horizontal page overflow.
* **Empty states:** pages show guidance when there is no data (AppTest renders pages with an empty store, too).
* **No hardcoded statistics:** every KPI and chart reads from the database or the JSONL logs.
* **Error states:** failed campaigns show their stored error; failed uploads show the validation message.

## Known limitations

* No login. The app binds to localhost only.
* Refresh is polling (2 s fragments), not push.
* The JSONL-based pages (Red Team Operations, Baseline vs Hardened, original reports) cover the original-format prompt attacks. Mixed engine campaigns are analysed in Campaign History, Benchmarking and the campaign reports.
