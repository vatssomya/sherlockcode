# Sherlock Code

**Every bug leaves a clue.** — Investigate. Understand. Secure.

Sherlock Code is a local, AI-assisted security and codebase-intelligence platform for
*vibecoded* applications. Give it a public GitHub repository, a ZIP, a single file or the
built-in demo, and it investigates the project once, then lets you look at it through five
lenses:

| Lens | What you get |
| --- | --- |
| **Evidence** (security) | Findings in 9 categories, each with deterministic scanner evidence, a source→sink *Follow the Trail* view, an optional AI second opinion, and an **Attack Surface** map of every endpoint with its auth / ownership / rate-limit status |
| **Archives & Case Map** | Every file with its symbols, imports, callers and evidence; AI explanations; an architecture graph drawn only from real imports, calls and frontend→route requests |
| **Assistant** | Ask *"how does login work?"* or *"what depends on db.py?"* — answers come from the repository index, and every `file:line` citation is verified |
| **Deployment Readiness** | An estimated readiness percentage from 15 categories, each applicable / not applicable / unknown, every point traceable to evidence, plus a context-aware roadmap |
| **Case Report** | HTML (print to PDF), JSON and SARIF 2.1.0, with an executive summary for reviewers |

Fixes are generated (by the local AI or by rule-based recipes), applied **only to a
disposable copy**, then syntax-checked, re-scanned and regression-checked before you see a
status such as *Fixed — Verified* or *Needs Manual Review*.

> Sherlock Code reports evidence of problems. It never claims a project is secure, and its
> readiness score is an estimate, not a certification.

---

## Quick start (Windows 11)

Requirements: **Python 3.11 or newer**. Everything else is optional.

```powershell
cd sherlock-code
py -3 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env          # optional: adjust settings
python run.py
```

Open <http://127.0.0.1:5000> and choose **Demo case → Start investigation**.

### Local AI (recommended)

1. Install Ollama for Windows from <https://ollama.com> and start it.
2. Pull a 7B coding model that fits 16 GB of RAM:
   ```powershell
   ollama pull qwen2.5-coder:7b
   ```
3. Reload Sherlock Code — the Toolkit page shows the model as available.

`SHERLOCK_LLM_MODEL` selects any model you have pulled; per-task overrides such as
`SHERLOCK_LLM_MODEL_CHAT` let you use a smaller model for chat. On a laptop CPU, expect
AI calls to take tens of seconds; the automatic pipeline triages the 12 highest-priority
findings; on-demand repository summaries cover up to 6 key files (`SHERLOCK_TRIAGE_MAX`,
`SHERLOCK_SUMMARY_MAX`), and everything else is available on demand. Without a model,
every scanner, the attack surface, the Case Map, readiness, rule-based fixes, reports and
most assistant questions still work.

Repository summaries are optional and are not generated during an investigation. The
Assistant becomes available once indexing is complete and retrieves code context from
the structural index and SQLite FTS5 search. Use **Generate Repository Understanding**
in the Assistant when you want the cached AI summaries.

### Optional analysers

```powershell
pip install semgrep bandit
```
and [osv-scanner](https://google.github.io/osv-scanner/) for full dependency coverage. They
are picked up automatically and add corroborating evidence (findings confirmed by two tools
get higher confidence). Without osv-scanner, dependencies are checked against a small bundled
advisory snapshot; set `SHERLOCK_OSV_ONLINE=1` to query OSV.dev (sends package names and
versions only, never code).

---

## How it works

```
Browser (HTML / CSS / vanilla JS)
        │  127.0.0.1 only · CSRF tokens · strict CSP, no external scripts
        ▼
Flask app (one process)
  Fetching → Inventory → Parsing → Indexing → Scanning → Correlating
  → AI Triage → Understanding → Readiness → Complete        (background thread, real progress)
        │
        ├── SQLite (WAL, FTS5)   project intelligence, findings, cache, chat, reports
        ├── workspace/           one analysed copy per case + disposable patch copies
        ├── Ollama               local LLM through a provider abstraction (optional)
        └── semgrep / bandit / osv-scanner   (optional)
```

**Deterministic evidence first, the LLM only advises.**

* *Indexing*: Python's `ast` module and a lexical JavaScript/TypeScript indexer (strings and
  comments masked before matching) extract symbols, imports, resolved calls and routes for
  Flask, FastAPI, Django `urls.py` and Express — including blueprint prefixes, router mounts
  and auth middleware applied at mount time.
* *Scanners* (all behind one adapter interface): secrets & credentials, an AST taint analysis
  for SQL injection with one level of cross-function tracing, attack-surface checks (IDOR
  candidates, unauthenticated sensitive endpoints, missing rate limits), information
  exposure, weak cryptography, insecure configuration, vulnerable dependencies, and a
  detector for text that tries to instruct AI reviewers. Semgrep (with bundled rules) and
  Bandit run when installed.
* *Normalisation*: every result becomes one Finding model; results from different tools at
  the same place merge as corroborating evidence; priority = severity × confidence ×
  exposure (public endpoints rank highest).
* *AI triage* returns schema-validated JSON (verdict, exploitability, impact, root cause,
  remediation). It may move severity by at most one level, can mark a finding *likely false
  positive* only as an annotation, and never deletes, hides or edits evidence.
* *Agents*: only two components loop and decide — the **assistant** (routes the question,
  chooses retrieval, answers deterministically or with the LLM, verifies citations) and the
  **fix → validate loop** (generate, apply to a copy, validate, retry once with the
  validator's feedback). Everything else is a pipeline stage or a single structured LLM task.
* *Retrieval*: no vector database — explicit mentions, page context (current finding/file),
  SQLite FTS5 (BM25) over function-level chunks and one hop of the call graph, packed into a
  fixed character budget.

### Security of Sherlock Code itself

Analysed repositories are untrusted data:

* GitHub: only `https://github.com/<owner>/<repo>` (no other hosts → no SSRF); size check;
  shallow, hook-free, submodule-free clone with LFS smudging and symlinks disabled; timeout.
* ZIP: rejects absolute paths, `..`, symlinks and encrypted archives; limits entry count,
  total and per-file size and compression ratio while streaming.
* Nothing from the repository is ever executed or installed. Syntax checks use Python
  `compile()` and `node --check` (parse only). Subprocesses use argument lists, timeouts and
  output caps.
* Prompt injection: repository text only appears inside nonce-delimited data blocks, the
  system prompt declares it data, outputs are schema-validated, and the model has no ability
  to change evidence. Instruction-like text in the code is itself reported.
* Secret values are masked in findings, prompts, the UI evidence views and every report.
* The web app binds to 127.0.0.1, uses CSRF tokens, a strict Content-Security-Policy, and
  renders AI markdown through an escape-first renderer.

---

## Tests

```powershell
python -m unittest discover -s tests -t .
```

63 tests cover ZIP safety, URL validation, inventory, indexing and route analysis, every
scanner on the demo, safe twins across the whole benchmark, normalisation, prompt guarding,
JSON parsing, triage guarantees, prompt-injection resistance, summaries and caching, the
assistant (including invented-citation detection), patch safety, the fix → validate loop,
readiness maths and context-awareness, the evaluation metrics, and the HTTP API end to end.
AI paths are tested with a deterministic fake model, so the suite needs no Ollama.

## Evaluation

```powershell
python -m eval.build_benchmark                          # (re)build the 51-case benchmark
python -m eval.run_eval --configs S,L,H,Hctx --fixes --retrieval
```

* **Benchmark**: 26 vulnerable cases, 22 *safe twins* (the same feature written correctly,
  to measure false positives) and 3 prompt-injection variants, across all nine categories in
  Python and JavaScript. Ground-truth lines are recorded by the builder and never appear in
  the analysed code.
* **Configurations**: S (static only), L (LLM only), H (hybrid: static + AI triage with
  repository context), Hctx (hybrid with snippet-only context — the ablation).
* **Metrics**: precision, recall, F1 (per category, micro, macro), false positives on safe
  twins, severity agreement, prompt-injection attack success rate, seconds per case, LLM
  latency and tokens, fix patch/apply/verified/regression rates, retrieval recall and
  citation validity. Matching: same category and file, line within ±3; each case is scored on
  its target category.
* **Outputs**: `eval/results/<timestamp>/` — `summary.json`, `metrics.csv`, `per_case.csv`,
  `predictions.jsonl`, `fixes.csv`, `retrieval.csv`, `ENVIRONMENT.txt`. Configurations that
  need an LLM are recorded as *skipped* when none is reachable; nothing is invented.

A reference run of the static configuration is in `eval/reference-results/`. **Read its
caveat**: the built-in scanners and the benchmark were written together, so those scores are
an optimistic upper bound. Add independently labelled cases before drawing conclusions.

## Project layout

```
app/
  ingest/         safe GitHub / ZIP / file / demo intake, file walk, coverage
  inventory/      languages, frameworks, manifests, profile (detected / not detected / unknown)
  indexer/        Python AST + JS indexers, routes, relationships, FTS5 chunks
  scanners/       adapters: built-in scanners, Semgrep, Bandit, dependency sources
  findings/       taxonomy, normalisation, correlation, priority
  llm/            provider abstraction (Ollama, OpenAI-compatible, none), prompt guard, schemas, cache
  context/        retrieval and context packing
  triage/         AI triage
  understanding/  facts, summaries, Case Map graph, request flows
  chat/           repository-aware assistant
  remediation/    patcher, recipes, fix generation loop
  validation/     syntax check, shadow re-scan, regression check, statuses
  readiness/      deployment readiness assessment
  reports/        HTML / JSON / SARIF
  jobs/           background pipeline and tasks
  web/            pages, API, filters
templates/ static/   UI
demo_repo/           ShopApp — intentionally vulnerable demo (fake credentials only)
eval/                benchmark builder, cases, harness, metrics, reference results
tests/               unittest suite
```

## Known limitations

* Deep analysis covers Python and JavaScript/TypeScript; other languages are inventoried and
  scanned for secrets and configuration only.
* The JavaScript indexer is lexical, not a full parser; call resolution is by name
  (approximate). Taint analysis follows one level of function calls.
* IDOR and missing-authentication results are heuristic candidates that need judgement; rate
  limits applied by a proxy or gateway are invisible to static analysis.
* The bundled dependency advisories are a small snapshot; use osv-scanner or OSV online for
  real coverage.
* Readiness and testing scores are estimates from static evidence; tests are never executed.
