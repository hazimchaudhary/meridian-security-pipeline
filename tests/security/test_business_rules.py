"""Custom test 2: Meridian business rules that no generic scanner knows.

Rules (assumed policy for the team that owns this application):
  R1  A claim amount is a plain number above 0, at most 10,000.00, with at most 2 decimals.
  R2  The server, never the client, decides a claim's owner and status.
  R3  The claim list shows only the signed-in user's claims.
  R4  An export must not contain cells that a spreadsheet would run as a formula.
  R5  An export for a month contains only that month's claims.

CWE-840 (business logic errors), CWE-915 (mass assignment), CWE-639,
CWE-1236 (CSV formula injection). OWASP WSTG-BUSL-01, WSTG-ATHZ-04.
"""
import csv
import io
from decimal import Decimal

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

MAX_AMOUNT = Decimal("10000.00")


def submit(client, **overrides):
    data = {"merchant": "Test Merchant", "amount": "12.50", "note": "test"} | overrides
    return client.post("/claim/new", data=data)


def claim_count(query):
    return query("SELECT COUNT(*) FROM claims")[0][0]


# --- R1: amount validation --------------------------------------------------

@pytest.mark.parametrize("amount", [
    "-500.00", "0", "0.00", "10000.01", "999999999", "1.999",
    "abc", "", "nan", "inf", "1e9", " 5", "5\n",
])
def test_r1_invalid_amount_is_refused(client_for, query, amount):
    client = client_for("staff_a")
    before = claim_count(query)
    resp = submit(client, amount=amount)
    assert resp.status_code == 400, f"amount {amount!r} accepted with {resp.status_code}"
    assert claim_count(query) == before


@pytest.mark.parametrize("amount", ["0.01", "12.5", "10000", "10000.00"])
def test_r1_boundary_amount_is_accepted(client_for, query, amount):
    client = client_for("staff_a")
    before = claim_count(query)
    assert submit(client, amount=amount).status_code == 302
    assert claim_count(query) == before + 1


@settings(max_examples=50, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(amount=st.one_of(
    st.decimals(max_value=Decimal("0"), allow_nan=False, allow_infinity=False, places=2),
    st.decimals(min_value=MAX_AMOUNT + Decimal("0.01"), max_value=Decimal("1e12"), places=2),
))
def test_r1_property_out_of_range_never_stored(client_for, query, amount):
    client = client_for("staff_a")
    before = claim_count(query)
    submit(client, amount=str(amount))
    assert claim_count(query) == before, f"stored out-of-range amount {amount}"


# --- R2: server-controlled fields -------------------------------------------

def test_r2_client_cannot_set_owner_status_or_id(client_for, query):
    client = client_for("staff_a")
    submit(client, merchant="Forged", user_id="3", status="approved", id="999")
    rows = query("SELECT id, user_id, status FROM claims WHERE merchant = 'Forged'")
    assert len(rows) == 1
    claim_id, user_id, status = rows[0]
    assert (user_id, status) == (1, "pending") and claim_id != 999


# --- R3: list isolation ------------------------------------------------------

def test_r3_list_shows_only_own_claims(client_for):
    body = client_for("staff_b").get("/").get_data(as_text=True)
    assert "Tesco" in body
    for other in ("Dublin Coach", "Aer Lingus", "Hotel Riu", "Amazon"):
        assert other not in body


# --- R4 and R5: export -------------------------------------------------------

def export_rows(client, month):
    resp = client.get(f"/export?month={month}")
    assert resp.status_code == 200, f"export failed with {resp.status_code}"
    return list(csv.DictReader(io.StringIO(resp.get_data(as_text=True))))


@pytest.mark.parametrize("payload", [
    '=HYPERLINK("http://example.invalid","open")', "+1+1", "-2+3", "@SUM(A1)", "\t=1+1",
])
def test_r4_export_neutralises_formulas(client_for, query, payload):
    submit(client_for("staff_a"), merchant=payload, note=payload)
    # Use whatever month the application files the new claim under, if it records one.
    columns = [row[1] for row in query("PRAGMA table_info(claims)")]
    month = "2026-09"
    if "submitted_on" in columns:
        month = query("SELECT substr(submitted_on, 1, 7) FROM claims ORDER BY id DESC LIMIT 1")[0][0]
    cells = [v for row in export_rows(client_for("finance"), month) for v in row.values()]
    assert any(payload.strip() in (v or "") for v in cells), "test setup: payload not exported"
    dangerous = [v for v in cells if v and v[0] in "=+-@\t\r"]
    assert not dangerous, f"formula cells in export: {dangerous}"


def test_r5_export_is_filtered_by_month(client_for):
    finance = client_for("finance")
    september = {r["merchant"] for r in export_rows(finance, "2026-09")}
    october = {r["merchant"] for r in export_rows(finance, "2026-10")}
    assert september == {"Dublin Coach", "Aer Lingus", "Tesco"}
    assert october == {"Hotel Riu", "Amazon"}
