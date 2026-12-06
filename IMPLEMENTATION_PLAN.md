# Sherlock Code — Implementation Plan

> *Every bug leaves a clue.* — Investigate. Understand. Secure.

Sherlock Code is a local, single-user web application that investigates a
(vibecoded) project: it ingests the code **once**, builds a persistent
"project intelligence" (inventory, index, routes, findings), and serves five
lenses from it: Security Investigation, Codebase Exploration (Archives + Case
Map), a repository-aware AI Assistant, Deployment Readiness and Reports.

The guiding rule: **deterministic evidence first, the LLM only advises.**
Nothing in the analysed repository is ever executed, and the LLM can never
hide, delete or downgrade evidence, or touch the original files.

---

## 1. Architecture

```
Browser (HTML/CSS/vanilla JS)
        │  HTTP (127.0.0.1 only, CSRF-protected)
        ▼
Flask app (one process)
 ├─ web/        pages + JSON API
 ├─ jobs/       ThreadPoolExecutor + analysis_jobs table (drives the progress screen)
 └─ pipeline:   ingest → inventory → index → scanners → findings → triage
                → understanding → readiness
        │
        ├─ SQLite (WAL) ── project intelligence, findings, cache, chat, reports
        ├─ workspace/   ── one read-only-by-convention copy of each project
        │                  + disposable copies for patch validation
        ├─ Ollama       ── local LLM over HTTP (optional; app degrades gracefully)
        └─ Optional CLIs ─ semgrep, bandit, osv-scanner (used when installed)
```

Two components are genuinely *agentic* (they decide and loop):
the **chat assistant** (routes a question, chooses retrieval, answers with
verified citations) and the **fix → validate loop** (generate, apply to a
disposable copy, check, retry once with the failure reason). Everything else
is a deterministic pipeline stage or a single, schema-validated LLM task.

## 2. Modules (`app/`)

| Module | Responsibility |
| --- | --- |
| `config.py` | All settings from env (`.env`), limits, model names |
| `db.py`, `models/schema.sql` | SQLite connection, schema, helpers |
| `ingest/` | GitHub URL validation + shallow clone, safe ZIP extraction, demo, single file, file filters |
| `inventory/` | Languages, frameworks, package managers, manifests, entry points, env vars, docs/tests/deploy files — each marked Detected / Not detected / Unknown / Not applicable |
| `indexer/` | Python `ast` indexer, JavaScript/TypeScript lexical indexer, route extraction (Flask, FastAPI, Django urls, Express), relationships, FTS5 chunks |
| `scanners/` | Adapter per scanner → normalized `RawFinding`; built-in scanners for all 9 categories + prompt-injection detector; Semgrep/Bandit/OSV adapters |
| `findings/` | Finding model, CWE/severity tables, fingerprinting, correlation/dedup, confidence, priority |
| `llm/` | `LLMProvider` → `OllamaProvider` / `OpenAICompatibleProvider` / `NullProvider`; guarded prompt builder; JSON parsing + Pydantic validation; cache + call log |
| `context/` | Retrieval (explicit mentions, FTS5 BM25, 1-hop graph, findings, page context) and token-budgeted packing |
| `triage/` | Per-finding AI triage, bounded ±1 severity, never deletes |
| `understanding/` | File/project facts + AI summaries (content-hash cached), Case Map graph, flow tracing |
| `chat/` | Intent router, deterministic answers for graph/finding queries, LLM answers with citation verification |
| `remediation/` | AI patch generation (search/replace blocks), rule-based recipes, safe patcher, unified diff |
| `validation/` | Disposable copy, syntax check (parse only), targeted re-scan, regression scan, LLM review, status |
| `readiness/` | App profile, 15 categories with applicability, transparent weighted score, blockers, roadmap |
| `reports/` | HTML (printable to PDF), JSON, SARIF 2.1.0, executive summary |
| `jobs/` | Background runner and the analysis pipeline |
| `web/` | Flask blueprints for pages and `/api/*` |

Top level: `templates/`, `static/`, `demo_repo/` (ShopApp, intentionally
vulnerable + safe twins), `eval/` (benchmark + CLI), `tests/` (unittest),
`workspace/` (runtime data, git-ignored).

## 3. Database design (SQLite)

`projects` (repository metadata folded in: source type/ref, commit, license) ·
`analysis_jobs` (stage, per-stage status, timings, tool status, coverage) ·
`files` · `symbols` · `relationships` (imports, calls, route→handler) ·
`routes` (method, path, handler, auth, authz, rate limit, params) ·
`dependencies` · `findings` (deterministic fields + separate `ai_*` fields) ·
`finding_evidence` (one row per tool/rule hit) · `chunks` + `chunks_fts`
(FTS5) · `summaries` (content-hash cache) · `chat_sessions` /
`chat_messages` · `patches` · `validation_results` · `readiness_assessments` /
`readiness_categories` · `reports` · `llm_calls` (cache + metrics).

`repositories` is merged into `projects` (always 1:1 here).

## 4. APIs (JSON, under `/api`)

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | App, DB, LLM, scanner availability |
| POST | `/api/cases` | Submit GitHub URL / ZIP / demo / single file → job |
| GET | `/api/jobs/<id>` | Real backend progress |
| GET | `/api/cases/<id>/findings` | Filterable findings |
| POST | `/api/findings/<id>/triage` | Run AI triage on demand |
| POST | `/api/findings/<id>/status` | User status (open / false positive / accepted risk) |
| GET | `/api/cases/<id>/files/<file_id>` | File content + facts |
| POST | `/api/cases/<id>/files/<file_id>/explain` | AI file explanation (cached) |
| GET | `/api/cases/<id>/graph` | Case Map nodes/edges (derived from code) |
| GET | `/api/cases/<id>/trail/<route_id>` | Request flow for a route |
| GET | `/api/cases/<id>/search?q=` | FTS5 code search |
| POST | `/api/cases/<id>/chat` | Assistant turn (with page context) |
| POST | `/api/findings/<id>/fix` | Generate patch (AI or rule-based) |
| POST | `/api/patches/<id>/validate` | Validate a patch |
| GET | `/api/patches/<id>/diff` | Download unified diff |
| POST | `/api/cases/<id>/readiness` | Recompute readiness |
| POST | `/api/cases/<id>/reports` | Generate HTML/JSON/SARIF reports |

## 5. UI pages

Landing → Investigation progress → **Case File** (dashboard) → Evidence
(security dashboard) → Evidence detail (code, deterministic evidence, AI
analysis, Follow the Trail, Solution, Validation) → Attack Surface →
Archives (tree, viewer, facts, AI explanation, search) → Case Map →
Assistant (full page + page-aware drawer) → Deployment Readiness →
Case Reports → Toolkit (scanner/LLM status and setup instructions).

## 6. Data flow

1. Submission creates a `project` and an `analysis_job`; a worker thread runs
   the pipeline, updating the job row after every stage (the progress page
   polls it — no fake progress).
2. Ingestion copies/extracts/clones into `workspace/projects/<id>/src` with
   limits; skipped files are recorded with reasons (coverage).
3. Inventory and index read files as text only.
4. Scanners run (built-in always; external if installed) → normalized →
   fingerprinted → correlated → stored with evidence.
5. AI triage runs on the highest-priority findings within a time budget;
   the rest stay "awaiting AI review" and can be triaged on demand.
6. Understanding: deterministic facts for every file; AI summaries for the
   top files (budgeted) and on demand.
7. Readiness is computed from stored evidence.
8. All lenses read from SQLite — the repository is never re-ingested.

## 7. Security model (Sherlock Code itself)

* GitHub only: strict `https://github.com/<owner>/<repo>` validation (no
  other hosts → no SSRF); size pre-check via GitHub API when reachable;
  `git clone --depth 1 --single-branch --no-recurse-submodules` with hooks
  disabled, LFS smudge off, `protocol.file.allow=never`, prompt disabled,
  timeout; ZIP-download fallback via codeload with size cap.
* ZIP: entry count, total and per-file uncompressed size, compression-ratio
  limits; reject absolute paths, `..`, drive letters, symlinks; resolve every
  target inside the workspace; streamed extraction aborts on breach.
* Files are read as text with size caps; symlinks are never followed;
  binaries, vendored, generated, build, cache, VCS and venv folders skipped.
* No repository code is executed: no installs, no build scripts. Syntax
  checks use Python `compile()` (parse only) and `node --check` (parse only).
* All subprocesses use argument lists (never `shell=True`), timeouts and
  output caps.
* Prompt injection: repository text is wrapped in nonce-delimited data blocks;
  the system prompt declares it data; outputs are schema-validated; the AI
  has no tools that change evidence; AI verdicts are shown beside, never
  instead of, scanner evidence; injection-like text is reported as a finding.
* Web: binds to 127.0.0.1, CSRF tokens, strict CSP (no external scripts),
  all repository/LLM text escaped; LLM markdown rendered by a server-side
  escaper; secret values masked everywhere (UI, prompts, reports).

## 8. Development phases

1. Foundation · 2. Submission & ingestion · 3. Inventory · 4. Indexing ·
5. Scanners · 6. Finding normalization · 7. Security dashboard ·
8. Ollama layer & triage · 9. Code explorer & Case Map · 10. Assistant ·
11. Remediation · 12. Validation · 13. Deployment readiness · 14. Reports ·
15. Evaluation · 16. UI polish.

## 9. Testing strategy

Stdlib `unittest` (no extra dependency): `python -m unittest discover tests`.
Covers ZIP safety (traversal, symlinks, bombs), GitHub URL validation,
inventory, indexing and route extraction, every built-in scanner on the demo
and benchmark, normalization/correlation, readiness maths, prompt guarding,
LLM response parsing (with a fake provider), patch application, validation,
chat retrieval/citation checks and the HTTP API end-to-end on the demo repo.

## 10. Evaluation strategy

`python -m eval.run_eval --configs S,L,H` runs the same pipeline headless on
`eval/benchmark/` (vulnerable cases **and safe twins**, prompt-injection
variants). A detection is a TP when category and file match and the line is
within ±3 (or the same function). Outputs per-category precision, recall, F1,
FP/FN, severity agreement, timings, LLM latency/tokens, fix apply/verified
rates and injection robustness as CSV + JSON under `eval/results/<stamp>/`.
L and H are marked *skipped* (never invented) when no LLM is reachable.
