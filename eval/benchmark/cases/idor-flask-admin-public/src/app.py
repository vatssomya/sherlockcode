from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')


@app.route("/admin/export")
def export_users():
    rows = get_db().execute("SELECT email, phone FROM users").fetchall()
    return jsonify(rows)
