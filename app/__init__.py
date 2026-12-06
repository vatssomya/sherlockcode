"""Sherlock Code — Flask application factory."""
from __future__ import annotations

import secrets

from flask import Flask, abort, g, request, session

from app import config, db

__version__ = "1.0.0"


def _secret_key() -> str:
    s = config.settings
    if s.secret_key:
        return s.secret_key
    key_file = s.workspace_dir / ".secret_key"
    if key_file.is_file():
        return key_file.read_text().strip()
    key = secrets.token_hex(32)
    key_file.write_text(key)
    return key


def create_app(testing: bool = False) -> Flask:
    s = config.settings
    s.ensure_dirs()
    app = Flask(
        __name__,
        template_folder=str(config.BASE_DIR / "templates"),
        static_folder=str(config.BASE_DIR / "static"),
    )
    app.config.update(
        SECRET_KEY=_secret_key(),
        MAX_CONTENT_LENGTH=s.max_upload_mb * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        TESTING=testing,
    )
    db.init_db()

    from app.jobs.runner import mark_interrupted_jobs
    mark_interrupted_jobs()

    # ---- CSRF: one token per session, required on every state-changing request
    @app.before_request
    def _csrf_protect():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        g.csrf = session["csrf"]
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
            if not sent or not secrets.compare_digest(sent, session["csrf"]):
                abort(400, description="Missing or invalid CSRF token. Reload the page and try again.")

    @app.after_request
    def _security_headers(resp):
        # No external scripts at all: the app works offline and repository
        # content can never pull in remote code.
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'",
        )
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        return resp

    @app.teardown_appcontext
    def _close(_exc):
        # keep per-thread connection open (worker threads reuse theirs);
        # request threads in the dev server are short-lived either way.
        pass

    @app.context_processor
    def _inject():
        return {"csrf_token": g.get("csrf", ""), "app_version": __version__}

    from app.web.filters import register_filters
    from app.web.pages import bp as pages_bp
    from app.web.api import bp as api_bp

    register_filters(app)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
    return app
