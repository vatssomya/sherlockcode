from flask import Blueprint, jsonify, request

from shopapp.db import find_product_safe, find_products_by_name

products_bp = Blueprint("products", __name__)


@products_bp.route("/products")
def search_products():
    # User input flows into db.find_products_by_name(), which builds SQL with %.
    term = request.args.get("q", "")
    return jsonify([dict(r) for r in find_products_by_name(term)])


@products_bp.route("/products/<int:product_id>")
def product_detail(product_id):
    # Public catalogue item; safe parameterised lookup.
    row = find_product_safe(product_id)
    return jsonify(dict(row) if row else {})
