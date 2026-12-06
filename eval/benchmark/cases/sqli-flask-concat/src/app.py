from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')


@app.route("/orders")
def orders():
    status = request.args.get("status")
    query = "SELECT * FROM orders WHERE status = '" + status + "'"
    rows = get_db().execute(query).fetchall()
    return jsonify(rows)
