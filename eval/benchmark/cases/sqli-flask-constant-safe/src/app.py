from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')

TABLE = "products"


@app.route("/count")
def count():
    n = get_db().execute(f"SELECT COUNT(*) FROM {TABLE}").fetchone()[0]
    return jsonify(count=n)
