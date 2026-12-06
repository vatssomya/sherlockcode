-- Sherlock Code schema (SQLite). Repository metadata lives in `projects`
-- because projects and repositories are always 1:1 in this tool.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL,
    source_type     TEXT NOT NULL,          -- github | zip | demo | file
    source_ref      TEXT,                   -- URL / original file name
    workspace_path  TEXT,
    commit_sha      TEXT,
    license         TEXT,
    status          TEXT NOT NULL DEFAULT 'queued',
    inventory_json  TEXT,                   -- full inventory (detected/not detected/unknown)
    profile_json    TEXT,                   -- app characteristics used by readiness
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS analysis_jobs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status        TEXT NOT NULL DEFAULT 'queued',   -- queued|running|complete|partial|failed|interrupted
    stage         TEXT,
    stages_json   TEXT,          -- [{key,label,status,detail,started,finished}]
    tools_json    TEXT,          -- scanner / LLM availability during this run
    coverage_json TEXT,
    error         TEXT,
    started_at    TEXT,
    finished_at   TEXT
);

CREATE TABLE IF NOT EXISTS files (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    path           TEXT NOT NULL,
    language       TEXT,
    role           TEXT,           -- route|service|model|config|auth|frontend|template|test|doc|manifest|other
    size           INTEGER,
    loc            INTEGER,
    sha256         TEXT,
    analyzed       INTEGER NOT NULL DEFAULT 0,
    skipped_reason TEXT,
    UNIQUE(project_id, path)
);
CREATE TABLE IF NOT EXISTS file_indexes (
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    path       TEXT NOT NULL,
    sha256     TEXT NOT NULL,
    language   TEXT NOT NULL,
    data       TEXT NOT NULL,
    PRIMARY KEY(project_id, path)
);

CREATE TABLE IF NOT EXISTS symbols (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_id     INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    qualname    TEXT NOT NULL,
    kind        TEXT NOT NULL,     -- function|class|method
    line_start  INTEGER,
    line_end    INTEGER,
    signature   TEXT,
    doc         TEXT
);
CREATE INDEX IF NOT EXISTS ix_symbols_name ON symbols(project_id, name);

CREATE TABLE IF NOT EXISTS relationships (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,     -- import | call | handles | external
    src_file    TEXT NOT NULL,
    src_symbol  TEXT,
    dst_file    TEXT,              -- resolved repo file (NULL if external/unresolved)
    dst_symbol  TEXT,
    dst_name    TEXT,              -- raw module / callee name
    line        INTEGER
);
CREATE INDEX IF NOT EXISTS ix_rel_src ON relationships(project_id, src_file);
CREATE INDEX IF NOT EXISTS ix_rel_dst ON relationships(project_id, dst_file);

CREATE TABLE IF NOT EXISTS routes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file        TEXT NOT NULL,
    line        INTEGER,
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    handler     TEXT,
    framework   TEXT,
    auth        TEXT,              -- required | public | unknown
    auth_evidence TEXT,
    authz       TEXT,              -- checked | missing | not_applicable | unknown
    authz_evidence TEXT,
    rate_limit  TEXT,              -- route | global | missing | unknown
    params_json TEXT,
    db_access   INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS dependencies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ecosystem   TEXT NOT NULL,     -- PyPI | npm
    name        TEXT NOT NULL,
    version     TEXT,
    spec        TEXT,
    pinned      INTEGER DEFAULT 0,
    manifest    TEXT,
    dev         INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id      INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    category        TEXT NOT NULL,
    cwe             TEXT,
    base_severity   TEXT NOT NULL,     -- deterministic
    severity        TEXT NOT NULL,     -- effective (AI may move ±1 level, recorded)
    confidence      TEXT NOT NULL,
    source_tools    TEXT,              -- JSON list
    rule_ids        TEXT,              -- JSON list
    file            TEXT,
    line_start      INTEGER,
    line_end        INTEGER,
    snippet         TEXT,
    message         TEXT,
    fingerprint     TEXT NOT NULL,
    trail_json      TEXT,              -- deterministic source->sink steps
    related_json    TEXT,              -- related files / route ids
    is_candidate    INTEGER DEFAULT 0, -- heuristic candidate (e.g. IDOR) needing judgement
    ai_status       TEXT NOT NULL DEFAULT 'pending',   -- pending|done|failed|unavailable
    ai_verdict      TEXT,              -- likely_true|likely_false_positive|uncertain
    ai_severity     TEXT,
    ai_json         TEXT,              -- explanation, root cause, impact, remediation...
    status          TEXT NOT NULL DEFAULT 'open',      -- open|false_positive|accepted_risk|resolved
    fix_status      TEXT,
    validation_status TEXT,
    priority        REAL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS ix_findings_project ON findings(project_id);

CREATE TABLE IF NOT EXISTS finding_evidence (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    tool        TEXT NOT NULL,
    rule_id     TEXT,
    message     TEXT,
    line        INTEGER,
    data_json   TEXT
);

CREATE TABLE IF NOT EXISTS chunks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file        TEXT NOT NULL,
    symbol      TEXT,
    line_start  INTEGER,
    line_end    INTEGER,
    text        TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    text, file, symbol, content='chunks', content_rowid='id', tokenize='porter unicode61'
);

CREATE TABLE IF NOT EXISTS summaries (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target         TEXT NOT NULL,       -- 'project' or file path
    content_hash   TEXT NOT NULL,
    model          TEXT,
    prompt_version TEXT,
    json           TEXT NOT NULL,
    created_at     TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(project_id, target, content_hash, model, prompt_version)
);

CREATE TABLE IF NOT EXISTS chat_sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title       TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      INTEGER NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
    role            TEXT NOT NULL,     -- user | assistant
    content         TEXT NOT NULL,
    intent          TEXT,
    page_context    TEXT,
    citations_json  TEXT,
    meta_json       TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS patches (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id   INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    finding_id   INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    origin       TEXT NOT NULL,        -- ai | rule
    attempt      INTEGER DEFAULT 1,
    explanation  TEXT,
    blocks_json  TEXT NOT NULL,
    diff         TEXT,
    apply_status TEXT,                 -- applied | failed
    apply_error  TEXT,
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS validation_results (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    patch_id    INTEGER NOT NULL REFERENCES patches(id) ON DELETE CASCADE,
    status      TEXT NOT NULL,
    steps_json  TEXT NOT NULL,
    duration_ms INTEGER,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS readiness_assessments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    overall       REAL,
    raw_overall   REAL,
    label         TEXT,
    cap_reason    TEXT,
    profile_json  TEXT,
    blockers_json TEXT,
    roadmap_json  TEXT,
    features_json TEXT,
    limitations_json TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS readiness_categories (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id  INTEGER NOT NULL REFERENCES readiness_assessments(id) ON DELETE CASCADE,
    key            TEXT NOT NULL,
    name           TEXT NOT NULL,
    applicability  TEXT NOT NULL,      -- applicable | not_applicable | unknown
    score          REAL,
    weight         REAL,
    reason         TEXT,
    evidence_json  TEXT
);

CREATE TABLE IF NOT EXISTS reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,       -- html | json | sarif
    path        TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS llm_calls (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    task           TEXT NOT NULL,
    model          TEXT,
    prompt_version TEXT,
    input_hash     TEXT NOT NULL,
    output         TEXT,
    ok             INTEGER,
    cached         INTEGER DEFAULT 0,
    latency_ms     INTEGER,
    tokens_in      INTEGER,
    tokens_out     INTEGER,
    error          TEXT,
    project_id     INTEGER,
    created_at     TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS ix_llm_cache ON llm_calls(input_hash, ok);
