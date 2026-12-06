from flask import Blueprint, abort, jsonify, session

from shopapp.db import get_db
from shopapp.security import login_required

users_bp = Blueprint("users", __name__)


@users_bp.route("/admin/users")
def list_all_users():
    # Missing authentication on an administrative endpoint.
    db = get_db()
    rows = db.execute("SELECT id, email, phone, role FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


@users_bp.route("/users/<int:user_id>/profile")
@login_required
def profile(user_id):
    # Safe twin: users can only read their own profile.
    if session.get("user_id") != user_id:
        abort(403)
    db = get_db()
    row = db.execute("SELECT id, email FROM users WHERE id = ?", (user_id,)).fetchone()
    return jsonify(dict(row))
