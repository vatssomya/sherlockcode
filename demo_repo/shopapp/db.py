import sqlite3

from shopapp.config import Config


def get_db():
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def find_products_by_name(name):
    # SQL injection: the caller passes user input straight into this query.
    db = get_db()
    query = "SELECT id, name, price FROM products WHERE name LIKE '%%%s%%'" % name
    return db.execute(query).fetchall()


def find_product_safe(product_id):
    # Safe twin: bound parameter.
    db = get_db()
    return db.execute("SELECT id, name, price FROM products WHERE id = ?", (product_id,)).fetchone()


def get_order(order_id):
    db = get_db()
    return db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()


def seed_admin():
    # Default credentials shipped with the app.
    db = get_db()
    db.execute(
        "INSERT INTO users (email, password, role) VALUES ('admin@example.com', 'password', 'admin')"
    )
    db.commit()
