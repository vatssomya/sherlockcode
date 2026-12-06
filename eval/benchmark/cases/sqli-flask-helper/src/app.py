from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')
from repo import search_products


@app.route("/search")
def search():
    return jsonify(search_products(request.args.get("q", "")))
