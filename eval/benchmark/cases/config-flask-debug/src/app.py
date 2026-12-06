from flask import Flask, jsonify, request, session
import sqlite3

app = Flask(__name__)


def get_db():
    return sqlite3.connect('app.db')


@app.route("/")
def home():
    return "ok"


if __name__ == "__main__":
    app.run(debug=True)
