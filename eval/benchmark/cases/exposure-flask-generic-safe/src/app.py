from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')
import logging

log = logging.getLogger(__name__)


@app.route("/report")
def report():
    try:
        return jsonify(get_db().execute("SELECT * FROM reports").fetchall())
    except Exception:
        log.exception("report failed")
        return jsonify(error="Something went wrong"), 500
