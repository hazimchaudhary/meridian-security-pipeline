# Meridian Expenses: automated security testing pipeline

A small Flask expense-claim portal (a CCT teaching application) with a CI pipeline
that blocks insecure changes. All data is fabricated. Run it on localhost only.

## Run the app

```
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python seed.py
set MERIDIAN_SECRET_KEY=<any long random value>   # Linux/macOS: export ...
python app.py                      # http://127.0.0.1:5000
```

## Run the checks

```
pip install -r requirements-dev.txt bandit==1.9.4 pip-audit==2.10.1
bandit -r . -x ./tests,./.venv --severity-level medium --confidence-level low
pip-audit -r requirements.txt
pytest tests/security
```

## What fails a build

| Check | Fails the build | Warns only |
|---|---|---|
| Gitleaks | Any finding, anywhere in history | Nothing |
| Bandit | Severity medium or higher, at any confidence | Everything else (`bandit.json` artifact) |
| pip-audit | Any known vulnerability in `requirements.txt` | Test-only dependencies |
| Custom tests | Any failure | Nothing |

## Custom tests

- `tests/security/test_access_policy.py`: every principal against every resource,
  generated from `policy.json`. A route with no policy entry fails the build.
- `tests/security/test_business_rules.py`: claim amount limits (including
  Hypothesis property tests), server-controlled fields, list isolation, CSV
  formula injection and export month filtering.

Set `APP_DIR` to point the tests at another version of the application.

## Known gaps

- No CSRF tokens (only `SameSite=Lax` cookies).
- No login rate limiting; sample passwords are weak on purpose.
- Roles are cached in the session until sign-out.
- Bandit does not scan the Jinja templates, and no test checks output escaping.
- No dynamic (DAST) scan.
