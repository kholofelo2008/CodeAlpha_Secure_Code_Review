"""
StudentNotes - remediated version after the secure code review.
Each fix is tagged with the finding it closes (see REPORT.md).
"""
import json
import os
import re
import secrets
import sqlite3
import subprocess
from functools import wraps
from pathlib import Path

from flask import Flask, request, session, redirect, send_from_directory, render_template_string, abort
from markupsafe import escape
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)       # fixes V1
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("HTTPS", "0") == "1",
                  MAX_CONTENT_LENGTH=1 * 1024 * 1024)
DB = "students.db"
UPLOAD_DIR = Path("uploads").resolve()
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")                              # allow-list for V9


def db():
    return sqlite3.connect(DB)


def init_db():
    con = db()
    con.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, is_admin INTEGER DEFAULT 0)")
    con.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT)")
    con.commit()


def login_required(view):                                                    # fixes V6
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect("/login")
        return view(*args, **kwargs)
    return wrapper


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not (3 <= len(username) <= 32) or len(password) < 10:
        abort(400, "Username 3-32 chars, password at least 10 chars")
    pw_hash = generate_password_hash(password)                               # fixes V3 (salted PBKDF2/scrypt)
    con = db()
    try:
        con.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, pw_hash))  # fixes V4
        con.commit()
    except sqlite3.IntegrityError:
        abort(409, "Username taken")
    return "registered"


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    row = db().execute("SELECT password FROM users WHERE username = ?", (username,)).fetchone()  # fixes V4
    if row and check_password_hash(row[0], request.form.get("password", "")):  # V2: no backdoor password
        session.clear()
        session["user"] = username
        return redirect("/notes")
    return "Invalid username or password", 401                               # fixes V5 (no reflection, no user enumeration)


@app.route("/notes")
@login_required
def notes():
    search = request.args.get("q", "")
    rows = db().execute("SELECT body FROM notes WHERE owner = ? AND body LIKE ?",
                        (session["user"], f"%{search}%")).fetchall()
    # fixes V7: static template, Jinja2 autoescaping handles user data
    return render_template_string("<h1>Results for {{ q }}</h1><ul>{% for r in rows %}<li>{{ r[0] }}</li>{% endfor %}</ul>",
                                  q=search, rows=rows)


@app.route("/download")
@login_required
def download():
    name = request.args.get("file", "")
    # fixes V8: send_from_directory refuses paths that escape UPLOAD_DIR
    return send_from_directory(UPLOAD_DIR, name, as_attachment=True)


@app.route("/ping")
@login_required
def ping():
    host = request.args.get("host", "127.0.0.1")
    if not HOST_RE.fullmatch(host) or host.startswith("-"):
        abort(400, "Invalid host")
    # fixes V9: no shell, arguments passed as a list, timeout set
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, timeout=5, check=False)  # nosec B603 B607 - validated input
    return f"<pre>{escape(result.stdout)}</pre>"


@app.route("/import", methods=["POST"])
@login_required
def import_notes():
    try:
        data = json.loads(request.data)                                      # fixes V10: JSON, never pickle
    except ValueError:
        abort(400, "Expected JSON")
    if not isinstance(data, list) or not all(isinstance(n, str) and len(n) < 5000 for n in data):
        abort(400, "Expected a list of note strings")
    con = db()
    con.executemany("INSERT INTO notes (owner, body) VALUES (?, ?)", [(session["user"], n) for n in data])
    con.commit()
    return f"imported {len(data)} notes"


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", debug=os.environ.get("FLASK_DEBUG") == "1")     # fixes V11
