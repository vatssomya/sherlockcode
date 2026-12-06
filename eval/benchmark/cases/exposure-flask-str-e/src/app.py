from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')


@app.route("/report")
def report():
    try:
        rows = get_db().execute("SELECT * FROM reports").fetchall()
        return jsonify(rows)
    except Exception as e:
        return jsonify(error=str(e)), 500
