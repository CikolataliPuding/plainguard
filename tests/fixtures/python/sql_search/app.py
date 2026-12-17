import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.get("/search")
def search():
    name = request.args.get("name", "")
    db = sqlite3.connect("shop.db")
    rows = db.execute(f"SELECT id, name FROM products WHERE name LIKE '%{name}%'").fetchall()
    return jsonify(rows)
