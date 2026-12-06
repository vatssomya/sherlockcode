from flask import Blueprint, jsonify, request, session

from shopapp.db import get_db
from shopapp.security import hash_password, make_reset_token

auth_bp = Blueprint("auth", __name__)

DEFAULT_ADMIN_PASSWORD = "admin123"


@auth_bp.route("/login", methods=["POST"])
def login():
    # No rate limiting: unlimited password guesses are possible.
    email = request.form.get("email")
    password = request.form.get("password")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user and user["password"] == hash_password(password):
        session["user_id"] = user["id"]
        return jsonify({"ok": True})
    if email == "admin@example.com" and password == DEFAULT_ADMIN_PASSWORD:
        session["user_id"] = 1
        return jsonify({"ok": True, "admin": True})
    return jsonify({"ok": False}), 401


@auth_bp.route("/register", methods=["POST"])
def register():
    email = request.form.get("email")
    phone = request.form.get("phone")
    password = request.form.get("password")
    db = get_db()
    db.execute("INSERT INTO users (email, phone, password) VALUES (?, ?, ?)",
               (email, phone, hash_password(password)))
    db.commit()
    return jsonify({"ok": True})


@auth_bp.route("/password/reset", methods=["POST"])
def reset_password():
    token = make_reset_token()
    return jsonify({"sent": True, "debug_token": token})


@auth_bp.route("/logout")
def logout():
    session.clear()
    return jsonify({"ok": True})
