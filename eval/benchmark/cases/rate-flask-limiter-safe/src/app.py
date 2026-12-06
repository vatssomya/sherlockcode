from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash

limiter = Limiter(get_remote_address, app=app, default_limits=["100 per hour"])


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    row = get_db().execute("SELECT password_hash FROM users WHERE email = ?", (request.form.get("email"),)).fetchone()
    return jsonify(ok=bool(row and check_password_hash(row[0], request.form.get("password", ""))))
