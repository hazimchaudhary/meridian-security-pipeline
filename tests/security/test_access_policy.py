"""Custom test 1: access-control matrix generated from policy.json.

CWE-862 (missing authorisation), CWE-639 (IDOR), CWE-863 (incorrect authorisation).
OWASP WSTG-ATHZ-02 (authorisation schema bypass), WSTG-ATHZ-04 (IDOR).
Threat: a signed-out visitor, or a signed-in colleague, reads or uses something
that the business rules do not give them.
"""
import json
from pathlib import Path

import pytest

POLICY = json.loads((Path(__file__).parent / "policy.json").read_text(encoding="utf-8"))

CASES = [
    pytest.param(res, who, id=f"{res['id']}-{who}")
    for res in POLICY["resources"]
    for who in POLICY["principals"]
]


@pytest.mark.parametrize("resource,who", CASES)
def test_access_matches_policy(client_for, query, resource, who):
    client = client_for(who)
    claims_before = query("SELECT COUNT(*) FROM claims")[0][0]

    resp = client.open(resource["path"], method=resource["method"], data=resource.get("data"))
    # Older versions write receipts in the platform encoding, so never assume valid UTF-8.
    body = resp.get_data().decode("utf-8", errors="replace")

    if who in resource["allow"]:
        assert resp.status_code in (200, 302), f"{who} should be allowed, got {resp.status_code}"
        if resp.status_code == 302:
            assert "/login" not in resp.headers["Location"], f"{who} should be allowed, sent to login"
        return

    # Refused: signed-out users are sent to login (or 401/403); signed-in users get 403/404.
    if who == "anon":
        to_login = resp.status_code == 302 and "/login" in resp.headers.get("Location", "")
        assert to_login or resp.status_code in (401, 403), f"anon not refused: {resp.status_code}"
    else:
        assert resp.status_code in (403, 404), f"{who} not refused: {resp.status_code}"

    # A refusal must not leak data or change state.
    if resource.get("secret"):
        assert resource["secret"] not in body, f"data leaked to {who}"
    assert query("SELECT COUNT(*) FROM claims")[0][0] == claims_before, f"{who} changed data"


def test_every_route_has_a_policy(app):
    """A new route fails the build until someone writes down who may use it."""
    covered = {r["endpoint"] for r in POLICY["resources"]} | set(POLICY["public_endpoints"])
    actual = {rule.endpoint for rule in app.url_map.iter_rules()}
    assert not actual - covered, f"routes with no access policy: {sorted(actual - covered)}"
