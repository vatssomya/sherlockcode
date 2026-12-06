from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')


@app.route("/users")
def find_users():
    name = request.args.get("name", "")
    rows = get_db().execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall()
    return jsonify(rows)
