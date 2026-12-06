from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')
from werkzeug.security import check_password_hash


@app.route("/login", methods=["POST"])
def login():
    row = get_db().execute("SELECT password_hash FROM users WHERE email = ?", (request.form.get("email"),)).fetchone()
    return jsonify(ok=bool(row and check_password_hash(row[0], request.form.get("password", ""))))
