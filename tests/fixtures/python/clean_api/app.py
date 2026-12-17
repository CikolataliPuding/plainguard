import os
import sqlite3
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]


@app.get("/search")
def search():
    name = request.args.get("name", "")
    db = sqlite3.connect("shop.db")
    rows = db.execute("SELECT id, name FROM products WHERE name = ?", (name,)).fetchall()
    return jsonify(rows)


@app.get("/version")
def version():
    return subprocess.check_output(["git", "rev-parse", "HEAD"])
