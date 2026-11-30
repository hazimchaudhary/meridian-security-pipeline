"""Shared fixtures. Every test gets a fresh copy of the app and a freshly seeded DB.

APP_DIR selects which version of the application is under test (default: this
repository). This lets the same tests run against older, vulnerable versions to
prove that they can fail.
"""
import importlib.util
import os
import shutil
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

APP_DIR = Path(os.environ.get("APP_DIR", Path(__file__).resolve().parents[1])).resolve()

# Seeded teaching accounts from the application's own seed script, not real credentials.
USERS = {
    "staff_a": ("jdoe", "password1"),
    "staff_b": ("rsmith", "letmein"),
    "finance": ("achen", "Summer2026"),
    "admin": ("admin", "admin"),
}


@pytest.fixture
def workdir(tmp_path):
    work = tmp_path / "app"
    work.mkdir()
    for name in ("app.py", "seed.py"):
        shutil.copy(APP_DIR / name, work / name)
    shutil.copytree(APP_DIR / "templates", work / "templates")
    subprocess.run([sys.executable, "seed.py"], cwd=work, check=True, capture_output=True)
    return work


@pytest.fixture
def app(workdir, monkeypatch):
    monkeypatch.setenv("MERIDIAN_SECRET_KEY", uuid.uuid4().hex)
    spec = importlib.util.spec_from_file_location(f"app_{uuid.uuid4().hex}", workdir / "app.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    module.app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False)
    yield module.app
    del sys.modules[spec.name]


@pytest.fixture
def client_for(app):
    """Return a factory giving a test client signed in as the named role."""
    def make(who):
        client = app.test_client()
        if who != "anon":
            username, password = USERS[who]
            resp = client.post("/login", data={"username": username, "password": password})
            assert resp.status_code == 302, f"test setup: could not sign in as {who}"
        return client
    return make


@pytest.fixture
def query(workdir):
    def run(sql, args=()):
        con = sqlite3.connect(workdir / "expenses.db")
        try:
            return con.execute(sql, args).fetchall()
        finally:
            con.close()
    return run
