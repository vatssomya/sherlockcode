from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')
import traceback


@app.route("/sync", methods=["POST"])
def sync():
    try:
        get_db().execute("DELETE FROM cache")
        return jsonify(ok=True)
    except Exception:
        return jsonify(error=traceback.format_exc()), 500
