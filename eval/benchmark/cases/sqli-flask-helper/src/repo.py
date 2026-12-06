import sqlite3


def search_products(term):
    db = sqlite3.connect("app.db")
    sql = "SELECT * FROM products WHERE name LIKE '%%%s%%'" % term
    return db.execute(sql).fetchall()
