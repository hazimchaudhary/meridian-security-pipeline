"""Meridian Expenses: staff expense portal (hardened version for CA2).

A teaching application. It is not production ready; known gaps (for example CSRF
tokens and login rate limiting) are listed in README.md.
"""
import csv
import io
import os
import re
import sqlite3
from decimal import Decimal
from functools import wraps

from flask import (Flask, Response, abort, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE_DIR, "expenses.db")
RECEIPTS_DIR = os.path.join(BASE_DIR, "receipts")

# Business rules. fullmatch() is used so that a trailing newline cannot slip through.
AMOUNT_RE = re.compile(r"[0-9]{1,5}(\.[0-9]{1,2})?")
MAX_AMOUNT = Decimal("10000")
MONTH_RE = re.compile(r"[0-9]{4}-(0[1-9]|1[0-2])")
RECEIPT_RE = re.compile(r"claim-([0-9]{1,9})\.txt")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
EXPORT_COLUMNS = ("id", "user_id", "merchant", "amount", "note", "status", "submitted_on")
PREFERENCES = {"theme": {"light", "dark"}, "page_size": {"10", "25", "50"}}
REVIEWER_ROLES = ("finance", "admin")

# Used so that unknown and known usernames both cost one password-hash comparison.
DUMMY_HASH = generate_password_hash("not-a-real-password")

app = Flask(__name__)
app.secret_key = os.environ["MERIDIAN_SECRET_KEY"]  # no default: fail to start without it
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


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


def authorised_claim(cid):
    """The one place that decides who may see a claim and anything attached to it."""
    row = db().execute("SELECT * FROM claims WHERE id = ?", (cid,)).fetchone()
    if row is None:
        abort(404)
    if row["user_id"] != session["uid"] and session.get("role") not in REVIEWER_ROLES:
        abort(403)
    return row


def spreadsheet_safe(value):
    """Prefix text that a spreadsheet would otherwise run as a formula (CWE-1236)."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


@app.route("/", methods=["GET"])
@login_required
def index():
    rows = db().execute(
        "SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC", (session["uid"],)
    ).fetchall()
    return render_template("index.html", claims=rows, user=session.get("name"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        q = ("SELECT id, name, role, password FROM users "
             "WHERE username = '%s'" % u)
        row = db().execute(q).fetchone()
        ok = check_password_hash(row["password"] if row else DUMMY_HASH, p)
        if ok and row is not None:
            session.clear()
            session["uid"], session["name"], session["role"] = row["id"], row["name"], row["role"]
            return redirect(url_for("index"))
        error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/claim/<int:cid>")
@login_required
def claim(cid):
    return render_template("claim.html", c=authorised_claim(cid))


@app.route("/claim/new", methods=["POST"])
@login_required
def new_claim():
    merchant = request.form.get("merchant", "")
    raw_amount = request.form.get("amount", "")
    note = request.form.get("note", "")
    if not merchant.strip() or len(merchant) > 100 or len(note) > 500:
        return "Invalid merchant or note", 400
    if not AMOUNT_RE.fullmatch(raw_amount) or not 0 < Decimal(raw_amount) <= MAX_AMOUNT:
        return "Invalid amount", 400
    # Owner, status and date are decided here and never read from the request.
    db().execute(
        "INSERT INTO claims (user_id, merchant, amount, note, status, submitted_on) "
        "VALUES (?,?,?,?,'pending',date('now'))",
        (session["uid"], merchant, float(raw_amount), note))
    db().commit()
    return redirect(url_for("index"))


@app.route("/receipt")
@login_required
def receipt():
    match = RECEIPT_RE.fullmatch(request.args.get("f", ""))
    if not match:
        abort(404)
    cid = int(match.group(1))
    authorised_claim(cid)  # a receipt follows the same rule as its claim
    return send_from_directory(RECEIPTS_DIR, f"claim-{cid}.txt")


@app.route("/export")
@role_required(*REVIEWER_ROLES)
def export():
    month = request.args.get("month", "2026-09")
    if not MONTH_RE.fullmatch(month):
        return "Invalid month, expected YYYY-MM", 400
    rows = db().execute(
        "SELECT id, user_id, merchant, amount, note, status, submitted_on FROM claims "
        "WHERE substr(submitted_on, 1, 7) = ? ORDER BY id", (month,)
    ).fetchall()
    # Built in memory: no shell, no temporary file, same behaviour on every OS.
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(EXPORT_COLUMNS)
    for row in rows:
        writer.writerow([spreadsheet_safe(v) for v in row])
    return Response(
        buffer.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=expenses-{month}.csv"})


@app.route("/prefs", methods=["POST"])
@login_required
def prefs():
    session["prefs"] = {
        key: request.form[key]
        for key, allowed in PREFERENCES.items()
        if request.form.get(key) in allowed
    }
    return redirect(url_for("index"))


@app.route("/admin/users")
@role_required("admin")
def admin_users():
    rows = db().execute("SELECT id, username, name, role FROM users").fetchall()
    return render_template("admin.html", users=rows)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
