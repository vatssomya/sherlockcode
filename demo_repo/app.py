"""ShopApp — a small, intentionally vulnerable demo shop for Sherlock Code.

DO NOT DEPLOY. Every credential in this repository is fake.
"""
from flask import Flask, jsonify, render_template

from shopapp.config import Config
from shopapp.routes.auth import auth_bp
from shopapp.routes.orders import orders_bp
from shopapp.routes.users import users_bp
from shopapp.routes.products import products_bp

app = Flask(__name__)
app.config.from_object(Config)

app.register_blueprint(auth_bp)
app.register_blueprint(orders_bp, url_prefix="/api")
app.register_blueprint(users_bp)
app.register_blueprint(products_bp, url_prefix="/api")


@app.route("/")
def home():
    return render_template("index.html")


@app.errorhandler(Exception)
def handle_error(e):
    # Information exposure: internal error details are sent to the client.
    return jsonify({"error": str(e), "type": type(e).__name__}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
