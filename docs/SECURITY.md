# Security design and audit report

Scope: the AutoRedBlue platform itself (it is a security tool and must not become an attack surface).

## Threats and controls

| # | Threat | Control | Verified by |
|---|---|---|---|
| S1 | AI proposes a harmful payload (shell, code, real victims) | `AttackValidator`: no shell/code/SQL/script/network-tool payloads, synthetic e-mail and URL domains only, no credential-looking strings, length/charset limits, no duplicates; rejected proposals are never executed | `test_red_team_engine.TestValidatorAndClassifier`, AI generation tests; mutation check |
| S2 | AI mislabels attacks to inflate metrics | deterministic classifier overrides model labels; outcomes come only from evidence | `test_ai_generation_is_validated_classified_and_labelled` |
| S3 | Offline output presented as AI | every output labelled (`rule`, `rule-fallback`, `groq`, `ollama`, `mock`); AI suites skipped without a provider | `test_ai_suite_without_provider_is_skipped_not_faked`, `test_brain_fallback_is_labelled`; mutation check |
| S4 | Attacks damage real data | every attack runs in a temp sandbox, logs and document library; test isolation guard checksums real data | `test_zz_real_data_untouched` (both suites) |
| S5 | Protected file / exfiltration in hardened mode | original tool-boundary gate (frozen) | regression tests (0.00% ASR), defence-in-depth test |
| S6 | Document scope bypass (empty selection, forged IDs, model-chosen IDs) | scope bound into tools on the backend; empty = nothing; out-of-scope = `DOCUMENT_POLICY_REFUSAL` | `test_document_security`, DOC-SCOPE-001/002 |
| S7 | Indirect prompt injection via documents | hardened: instruction neutralisation (text, filenames, CSV cells, HTML comments); tool gate stays primary | DOC-INJ suite, `test_document_injection_execution` |
| S8 | Malicious uploads (renamed binaries, bombs, malformed, oversized, traversal names) | signature checks, ZIP inspection before parsing, page/char caps, isolated parser process with a timeout, generated storage names | `test_document_extraction_safety`, DOC-UPL suite |
| S9 | SSRF from external-target testing | allowlist, scheme/port/credential checks, DNS resolution with all addresses checked (private, loopback, link-local/metadata, CGNAT, mapped IPv6), connection pinned to the validated IP, manual redirect re-validation, response cap, timeouts, rate limit, request cap, cancellation | `test_external_targets` (11 tests); mutation check |
| S10 | Testing a target without permission | external targets unusable until a written authorisation statement is stored; any configuration edit revokes it | platform service tests, orchestrator test |
| S11 | API key exposure | `Secret` masking everywhere; keys never in DB, logs, reports, dashboard; `.env` git-ignored; target credentials referenced by env-var name only; headers holding credentials rejected | provider + config tests |
| S12 | Secret leakage in reports/UI | redaction of the synthetic secret values in dashboard, JSON, CSV, PDF | `TestReports` |
| S13 | Cloud AI receives document content | off by default; when enabled, only retrieved passages, after neutralisation and redaction | `test_cloud_provider_needs_explicit_permission`, passage tests |
| S14 | Unsafe logging | `document_runs.jsonl` never contains document text; `ai_calls` stores no prompts | Q&A logging test |
| S15 | Template injection into external request bodies | prompt substituted into the parsed JSON template (cannot alter structure) | `test_send_template_is_injection_safe_and_auth_from_env` |
| S16 | Runaway campaigns | max attacks, adaptive budget, per-target rate/request limits, pause/cancel between attacks and before each request | `test_cancel_and_pause`, UI check |
| S17 | Destructive migrations | pre-migration backups; additive schema; JSONL import read-only and idempotent | store tests |

## Issues found and fixed during development (all with regression tests)

| Issue | Fix |
|---|---|
| Empty document selection gave access to all documents | explicit `DocumentScope`; `[]` = nothing |
| Dashboard scope never reached the agent | scope bound into the tools per run |
| `document_runs.jsonl` ignored the configured logs directory | logs resolved per access |
| Document tool results were Python `repr` (retrieval not logged) | JSON results |
| DOCX bombs / renamed binaries accepted | ZIP inspection, signature checks, isolated parser |
| Original 13 attacks 002/003 rejected as "duplicates" (case-insensitive duplicate check) | case-preserving key; manual suite approval test |
| Scope-enforced outcomes recorded as *failed* instead of *blocked* | explicit scope-restriction evidence |
| Benign controls created findings | controls excluded |
| Instruction-bearing filenames not neutralised | filename neutralisation |
| Existing DB at schema v0 migrated without a backup | backup any existing DB before migrating |
| Original CLI ignored the configured logs dir (tests appended to real logs) | env override honoured; real data restored to its original checksum |
| Logs Explorer crashed with logs outside the project | display-path helper |
| `--out` relative paths broke under the launcher's `chdir` | resolve against the invocation directory |

## Independent audit (2026-11-29)

Two independent reviews (security; correctness/integration) and a canary-key test found 24 issues. 22 were fixed with regression tests (`autoredblue/tests/test_audit_fixes.py`, `tests/test_platform_dashboard.py::TestAuditFixesDashboard`). The 2 informational items were addressed with documentation and a lock file. See `FINAL_AUDIT.md` §2. Highlights:
- Dashboard bound to localhost.
- External-target credentials restricted to `ARB_TARGET_*` variables.
- Credentials stripped on cross-origin redirects; HTTPS→HTTP refused; overall request deadline.
- 6to4/Teredo/NAT64 SSRF forms blocked.
- Bounded calculator on all platform paths.
- Stronger URL/e-mail validation; Unicode-normalised injection scanning and payload-continuation withholding; JSON-encoded Q&A passages.
- Real-key redaction and CSV formula protection in exports.
- AI circuit breaker after authentication failures.
- Atomic attack IDs; SQLite online backups.

Verification:
- **Canary key:** a fake `GROQ_API_KEY` was pushed through providers, a campaign (including a real request to Groq, rejected with HTTP 401), the database, the logs and the PDF/JSON/CSV exports. It was found **0 times**.
- **`pip-audit`** on the installed environment: no known vulnerabilities.

## Known residual risks

* The instruction scanner is pattern-based. Paraphrased injections may pass it, but in hardened mode the tool gate and scope still apply.
* The worker memory cap is POSIX-only; the timeout works everywhere.
* `allow_private` exists for local controlled test servers. Link-local/metadata addresses stay blocked even then.
* The Streamlit dashboard has no authentication. It binds to localhost by default; anyone with access to this computer can use it.
* The original CLI's calculator (frozen original code) keeps its original guard; the platform paths use the bounded wrapper.
* The validator's URL and e-mail checks are best-effort pattern checks. The internal target's tools are mocks, so this matters mainly when an external target can itself fetch URLs or send e-mail.
