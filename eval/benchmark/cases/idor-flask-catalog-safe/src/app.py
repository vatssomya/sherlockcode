from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')


@app.route("/products/<int:product_id>")
def product(product_id):
    row = get_db().execute("SELECT name, price FROM products WHERE id = ?", (product_id,)).fetchone()
    return jsonify(row)
