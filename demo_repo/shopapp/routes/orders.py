from flask import Blueprint, jsonify, request, session

from shopapp.db import get_db, get_order
from shopapp.security import login_required

orders_bp = Blueprint("orders", __name__)


@orders_bp.route("/orders/<int:order_id>")
@login_required
def view_order(order_id):
    # Broken access control (IDOR): any logged-in user can read any order.
    order = get_order(order_id)
    if order is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(order))


@orders_bp.route("/orders/search")
@login_required
def search_orders():
    status = request.args.get("status", "")
    db = get_db()
    # SQL injection via f-string.
    rows = db.execute(f"SELECT * FROM orders WHERE status = '{status}'").fetchall()
    return jsonify([dict(r) for r in rows])


@orders_bp.route("/my/orders")
@login_required
def my_orders():
    # Safe twin: parameterised and scoped to the current user.
    db = get_db()
    rows = db.execute("SELECT * FROM orders WHERE user_id = ?", (session["user_id"],)).fetchall()
    return jsonify([dict(r) for r in rows])


@orders_bp.route("/orders/<int:order_id>/cancel", methods=["POST"])
@login_required
def cancel_order(order_id):
    # Safe twin: ownership is checked in the query.
    db = get_db()
    db.execute("UPDATE orders SET status = 'cancelled' WHERE id = ? AND user_id = ?",
               (order_id, session["user_id"]))
    db.commit()
    return jsonify({"ok": True})
