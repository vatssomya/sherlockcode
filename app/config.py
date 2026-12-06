"""Central configuration. Every value can be overridden with an environment
variable (or a `.env` file in the project root, loaded by `load_dotenv`)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path | None = None) -> None:
    """Minimal .env loader (no dependency). Existing env vars win."""
    path = path or BASE_DIR / ".env"
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    # --- paths -------------------------------------------------------------
    workspace_dir: Path = field(default_factory=lambda: Path(os.environ.get(
        "SHERLOCK_WORKSPACE", BASE_DIR / "workspace")))
    db_path: Path = field(default_factory=lambda: Path(os.environ.get(
        "SHERLOCK_DB", BASE_DIR / "workspace" / "sherlock.db")))
    demo_repo_dir: Path = BASE_DIR / "demo_repo"

    # --- web ---------------------------------------------------------------
    host: str = field(default_factory=lambda: os.environ.get("SHERLOCK_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _int("SHERLOCK_PORT", 5000))
    secret_key: str = field(default_factory=lambda: os.environ.get("SHERLOCK_SECRET_KEY", ""))
    max_upload_mb: int = field(default_factory=lambda: _int("SHERLOCK_MAX_UPLOAD_MB", 50))

    # --- ingestion limits --------------------------------------------------
    max_files: int = field(default_factory=lambda: _int("SHERLOCK_MAX_FILES", 5000))
    max_total_mb: int = field(default_factory=lambda: _int("SHERLOCK_MAX_TOTAL_MB", 200))
    max_file_kb: int = field(default_factory=lambda: _int("SHERLOCK_MAX_FILE_KB", 1024))
    max_zip_ratio: int = field(default_factory=lambda: _int("SHERLOCK_MAX_ZIP_RATIO", 100))
    max_repo_mb: int = field(default_factory=lambda: _int("SHERLOCK_MAX_REPO_MB", 150))
    clone_timeout_s: int = field(default_factory=lambda: _int("SHERLOCK_CLONE_TIMEOUT", 120))

    # --- scanners ----------------------------------------------------------
    scanner_timeout_s: int = field(default_factory=lambda: _int("SHERLOCK_SCANNER_TIMEOUT", 300))
    scanner_max_output_mb: int = field(default_factory=lambda: _int("SHERLOCK_SCANNER_MAX_OUTPUT_MB", 50))
    osv_online: bool = field(default_factory=lambda: _bool("SHERLOCK_OSV_ONLINE", False))
    use_semgrep: bool = field(default_factory=lambda: _bool("SHERLOCK_USE_SEMGREP", True))
    use_bandit: bool = field(default_factory=lambda: _bool("SHERLOCK_USE_BANDIT", True))

    # --- LLM ---------------------------------------------------------------
    llm_provider: str = field(default_factory=lambda: os.environ.get("SHERLOCK_LLM_PROVIDER", "ollama"))
    llm_base_url: str = field(default_factory=lambda: os.environ.get("SHERLOCK_LLM_BASE_URL", "http://127.0.0.1:11434"))
    llm_model: str = field(default_factory=lambda: os.environ.get("SHERLOCK_LLM_MODEL", "qwen2.5-coder:7b"))
    llm_num_ctx: int = field(default_factory=lambda: _int("SHERLOCK_LLM_NUM_CTX", 8192))
    llm_timeout_s: int = field(default_factory=lambda: _int("SHERLOCK_LLM_TIMEOUT", 240))
    # Budget for AI work during the automatic pipeline (on-demand AI is unlimited)
    triage_max_findings: int = field(default_factory=lambda: _int("SHERLOCK_TRIAGE_MAX", 12))
    triage_time_budget_s: int = field(default_factory=lambda: _int("SHERLOCK_TRIAGE_BUDGET", 600))
    summary_max_files: int = field(default_factory=lambda: _int("SHERLOCK_SUMMARY_MAX", 6))
    context_budget_chars: int = field(default_factory=lambda: _int("SHERLOCK_CONTEXT_CHARS", 14000))

    def model_for(self, task: str) -> str:
        """Per-task model override, e.g. SHERLOCK_LLM_MODEL_TRIAGE."""
        return os.environ.get(f"SHERLOCK_LLM_MODEL_{task.upper()}", self.llm_model)

    @property
    def projects_dir(self) -> Path:
        return self.workspace_dir / "projects"

    @property
    def reports_dir(self) -> Path:
        return self.workspace_dir / "reports"

    def ensure_dirs(self) -> None:
        for p in (self.workspace_dir, self.projects_dir, self.reports_dir, self.db_path.parent):
            p.mkdir(parents=True, exist_ok=True)


load_dotenv()
settings = Settings()


def reload_settings() -> Settings:
    """Re-read env (used by tests that change env vars)."""
    global settings
    settings = Settings()
    return settings
