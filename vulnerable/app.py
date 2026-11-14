"""
StudentNotes - a small Flask app where students register, log in, save notes,
download files and ping a server. Written the "quick and dirty" way.
THIS VERSION IS INTENTIONALLY INSECURE - it is the code under review.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request, session, redirect, send_file, render_template_string

app = Flask(__name__)
app.secret_key = "supersecret123"                     # [V1] hard-coded secret
DB = "students.db"
ADMIN_PASSWORD = "admin@2026"                         # [V2] hard-coded credential
UPLOAD_DIR = "uploads"


def db():
    return sqlite3.connect(DB)


def init_db():
    con = db()
    con.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT)")
    con.commit()


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    pw_hash = hashlib.md5(password.encode()).hexdigest()   # [V3] weak, unsalted hash
    con = db()
    con.execute(f"INSERT INTO users (username, password) VALUES ('{username}', '{pw_hash}')")  # [V4] SQLi
    con.commit()
    return "registered"


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    pw_hash = hashlib.md5(request.form["password"].encode()).hexdigest()
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + pw_hash + "'"
    row = db().execute(query).fetchone()                 # [V4] SQL injection -> login bypass
    if row or request.form["password"] == ADMIN_PASSWORD:
        session["user"] = username
        return redirect("/notes")
    return f"Login failed for {username}", 401           # [V5] reflected input


@app.route("/notes")
def notes():
    user = session.get("user")                           # [V6] no auth check: user may be None
    search = request.args.get("q", "")
    rows = db().execute(f"SELECT body FROM notes WHERE owner='{user}' AND body LIKE '%{search}%'").fetchall()
    items = "".join(f"<li>{r[0]}</li>" for r in rows)
    # [V7] XSS: user data rendered as a template, no escaping (also SSTI)
    return render_template_string(f"<h1>Results for {search}</h1><ul>{items}</ul>")


@app.route("/download")
def download():
    name = request.args.get("file")
    return send_file(os.path.join(UPLOAD_DIR, name))     # [V8] path traversal (../../etc/passwd)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)  # [V9] command injection
    return out


@app.route("/import", methods=["POST"])
def import_notes():
    data = pickle.loads(request.data)                    # [V10] insecure deserialization -> RCE
    return f"imported {len(data)} notes"


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", debug=True)                  # [V11] debug mode exposed on all interfaces
