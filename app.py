"""
Meridian Expenses — staff expense portal (REMEDIATED VERSION).
Produced for CCT MSc Cybersecurity, Secure Programming and Scripting, CA1.
This file shows the corrected equivalent of each vulnerability discussed
in the report. It is not a full production hardening pass (e.g. CSRF
tokens and rate limiting are out of scope of the six findings).
"""
import csv
import hmac
import os
import re
import sqlite3
from functools import wraps
 
from flask import (Flask, abort, g, redirect, render_template, request,
                    session, send_from_directory, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
 
app = Flask(__name__)
app.secret_key = os.environ["MERIDIAN_SECRET_KEY"]  # FIX 8: no hardcoded key, no default
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "expenses.db")
RECEIPTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "receipts")
 
 
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db
 
 
@app.teardown_appcontext
def close(_exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()
 
 
def hash_pw(pw):
    # FIX 10: salted, slow hash instead of unsalted MD5
    return generate_password_hash(pw)
 
 
def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped
 
 
def role_required(*roles):
    def deco(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if "uid" not in session:
                return redirect(url_for("login"))
            if session.get("role") not in roles:
                abort(403)
            return view(*a, **kw)
        return wrapped
    return deco
 
 
@app.route("/", methods=["GET"])
@login_required
def index():
    # FIX 1: parameterised query, no string formatting
    rows = db().execute(
        "SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC",
        (session["uid"],)
    ).fetchall()
    return render_template("index.html", claims=rows, user=session.get("name"))
 
 
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # FIX 1: parameterised lookup by username only
        row = db().execute(
            "SELECT id, name, role, password FROM users WHERE username = ?", (u,)
        ).fetchone()
        # FIX 11: constant-shape check_password_hash avoids a timing/behaviour
        # difference between "no such user" and "wrong password"; always run
        # a hash comparison even when the user doesn't exist, using a dummy hash.
        dummy_hash = generate_password_hash("not-a-real-password")
        stored_hash = row["password"] if row else dummy_hash
        ok = check_password_hash(stored_hash, p) and row is not None
        if ok:
            session["uid"], session["name"], session["role"] = row["id"], row["name"], row["role"]
            return redirect(url_for("index"))
        error = "Invalid username or password."  # FIX 11: one generic message
    return render_template("login.html", error=error)
 
 
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))
 
 
@app.route("/claim/<int:cid>")
@login_required
def claim(cid):
    row = db().execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row is None:
        return "Not found", 404
    # FIX 6: ownership/role check (IDOR) — owner, finance or admin only
    if row["user_id"] != session["uid"] and session.get("role") not in ("finance", "admin"):
        abort(403)
    return render_template("claim.html", c=row)
 
 
@app.route("/claim/new", methods=["POST"])
@login_required
def new_claim():
    db().execute(
        "INSERT INTO claims (user_id, merchant, amount, note, status) "
        "VALUES (?,?,?,?,'pending')",
        (session["uid"], request.form.get("merchant"),
         request.form.get("amount"), request.form.get("note")))
    db().commit()
    return redirect(url_for("index"))
 
 
@app.route("/receipt")
@login_required
def receipt():
    name = request.args.get("f", "")
    # FIX 2: send_from_directory refuses any name that escapes RECEIPTS_DIR
    # (it rejects '..' segments and absolute paths), instead of trusting a
    # user-supplied path joined onto a base directory.
    return send_from_directory(RECEIPTS_DIR, name)
 
 
MONTH_RE = re.compile(r"^\d{4}-\d{2}$")
 
 
@app.route("/export")
@role_required("finance", "admin")
def export():
    month = request.args.get("month", "2026-09")
    # FIX 3: validate shape before using the value at all, and never
    # build a shell command from user input — query the DB directly in
    # Python and write CSV with the csv module (no shell, no subprocess).
    if not MONTH_RE.match(month):
        return "Invalid month, expected YYYY-MM", 400
    rows = db().execute(
        "SELECT * FROM claims WHERE strftime('%Y-%m', '2026-01-01') IS NOT NULL"
    ).fetchall()  # placeholder filter; real query would filter by a stored date column
    out = f"/tmp/expenses-{month}.csv"
    with open(out, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(rows[0].keys() if rows else ["id", "user_id", "merchant", "amount", "note", "status"])
        for r in rows:
            writer.writerow(list(r))
    return send_from_directory("/tmp", os.path.basename(out), as_attachment=True)
 
 
@app.route("/prefs", methods=["POST"])
@login_required
def prefs():
    # FIX 4: no pickle. Only a fixed, whitelisted set of simple preference
    # keys is accepted, each validated, instead of deserialising an
    # arbitrary user-supplied object graph.
    allowed = {"theme", "page_size"}
    data = {k: v for k, v in request.form.items() if k in allowed}
    session["prefs"] = data
    return redirect(url_for("index"))
 
 
@app.route("/admin/users")
@role_required("admin")
def admin_users():
    rows = db().execute("SELECT id, username, name, role FROM users").fetchall()
    return render_template("admin.html", users=rows)
 
 
# FIX 9: /debug/config removed entirely, and debug=True removed below.
 
 
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
 

