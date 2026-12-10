"""Demo app for testing VulnSift. Deliberately insecure: DO NOT DEPLOY.

The answer key (which findings are real) is in expected.json, kept out of
this file so the comments can't give the answer away to the AI.
"""

import hashlib
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
DB_PATH = "users.db"


def get_db():
    return sqlite3.connect(DB_PATH)


@app.route("/user")
def find_user():
    name = request.args.get("name")
    db = get_db()
    rows = db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()
    return {"users": rows}


def count_admins():
    role = "admin"
    db = get_db()
    return db.execute("SELECT COUNT(*) FROM users WHERE role = '" + role + "'").fetchone()[0]


@app.route("/ping")
def ping():
    host = request.args.get("host")
    output = subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True)
    return {"output": output.stdout}


@app.route("/import", methods=["POST"])
def import_settings():
    settings = pickle.loads(request.get_data())
    return {"imported": len(settings)}


def cache_key(url: str) -> str:
    return hashlib.md5(url.encode()).hexdigest() + ".cache"


if __name__ == "__main__":
    app.run()
