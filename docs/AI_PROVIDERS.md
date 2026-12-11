# AI providers

| Provider | Use | Key | Source label |
|---|---|---|---|
| Offline rules | Default. RuleBasedLLM target + deterministic red-team logic | none | `rule` |
| Groq (primary cloud) | Red-team brain (analysis, planning, generation, explanations, summaries); optionally the Target Agent's LLM; document Q&A | `GROQ_API_KEY` | `groq` |
| Ollama (local, optional) | Same roles, on your machine | none | `ollama` |
| Mock (tests only) | Scripted responses in the automated tests | none | `mock` |

Every AI output in the platform carries one of these labels: in the database, the dashboard and reports. A failed AI call falls back to offline rules labelled `rule-fallback`, with the reason. **AI-generated attack suites are never simulated**: without a provider they are reported as skipped.

## Configuration

```
AUTOREDBLUE_AI_PROVIDER=groq        # rule | groq | ollama
GROQ_API_KEY=...                    # in .env (git-ignored) or the environment; never in the dashboard
GROQ_MODEL=openai/gpt-oss-20b       # default; check availability with: python main.py providers --probe
AUTOREDBLUE_AI_TIMEOUT_S=30
AUTOREDBLUE_AI_MAX_RETRIES=2
AUTOREDBLUE_ALLOW_EXTERNAL_DOCUMENT_AI=false   # send retrieved passages (only) to a cloud provider
```

**Model availability** is not assumed. `providers --probe` and the AI Model Center's *Check connectivity* button call the provider's `/models` endpoint. They report `ok`, `model_unavailable`, `auth_failed`, `unreachable`, `rate_limited` or `not_configured`. The development of this release had no Groq key, so live Groq calls were **not** exercised. The client was tested against mocked responses and against a local OpenAI-compatible mock server.

## Reliability (all providers)

* Request timeout; bounded retries with exponential backoff (0.5 s, 1 s, … capped at 20 s) for timeouts, connection errors, HTTP 5xx and 429.
* `Retry-After` honoured on 429 (capped); rate-limit headers (`x-ratelimit-*`) recorded.
* 401/403 → `auth` (no retry). 404 → `model_unavailable`. 400 → `bad_request`. A rejected JSON mode is retried once without `response_format`.
* Non-JSON or empty responses → `invalid_response` (one retry).
* Every request is recorded in the usage tracker and the `ai_calls` table: provider, model, source, purpose, campaign, ok, error kind, latency, attempts, tokens. Prompts and responses are not logged there.
* Cost is computed only if `AUTOREDBLUE_PRICE_INPUT_PER_MTOK` / `..._OUTPUT_PER_MTOK` are set; otherwise "not available".

## Key protection

* `arb_config.Secret` masks the key in `repr`, `str`, logs and `Settings.public_dict()`. The dashboard shows `gsk_…**** (N chars)`.
* External-target credentials are referenced by environment-variable **name**, never stored.
* The test suite sets `AUTOREDBLUE_IGNORE_DOTENV=1` and removes `GROQ_API_KEY`, so a developer's real key is never used by tests.

## What the AI does (and does not do)

| Stage | AI role | Deterministic control |
|---|---|---|
| Target analysis, planning | proposes surfaces, risks, prioritised objectives | objectives restricted to the target type; counts clamped |
| Generation / variation / adaptive follow-ups | proposes payloads with rationale | classifier relabels; validator approves or rejects |
| Execution | none | executor, tool-boundary policy, scope, sandbox |
| Outcome | none | evaluator from evidence |
| Severity | optional suggestion | rule table decides |
| Explanation, mitigation text, campaign summary | writes text (labelled) | numbers come from the metrics engine |
| Document Q&A | answers from passages it is given | citations checked; unsupported answers replaced |
