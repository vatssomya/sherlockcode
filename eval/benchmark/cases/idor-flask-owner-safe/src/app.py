from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')
from functools import wraps


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get('user_id'):
            return jsonify(error='login'), 401
        return f(*a, **k)
    return w


@app.route("/invoices/<int:invoice_id>")
@login_required
def invoice(invoice_id):
    row = get_db().execute("SELECT * FROM invoices WHERE id = ? AND user_id = ?", (invoice_id, session["user_id"])).fetchone()
    return jsonify(row)
