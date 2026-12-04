"""Referent projection: what is committed, what is shown, and what may change.

Covers the projection's granularity, the legitimate (signed) update path, what the user
verifies, and the commitment being exactly the agreed value.
"""
import hashlib
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.responses import HTMLResponse

from app import commitment_confinement, core, db
from app.intent_codec import canonical_json
from app.presentation import render_intent_fields
from app.referents import content_digest, project
from app.routes import banking


@pytest.fixture
def bank():
    with tempfile.TemporaryDirectory() as directory, \
            patch.object(db, "DB_PATH", Path(directory) / "bank.db"), \
            patch.object(core, "RSI_ENABLED", True), \
            patch.object(commitment_confinement, "KOFN_ENABLED", True), \
            patch.object(commitment_confinement, "KOFN_ROOT_B_MODE", "inprocess"):
        db.init_db()
        with db.db_connect() as conn:
            user = conn.execute(
                "INSERT INTO users (email,password_hash,created_at) VALUES ('p@example.invalid','x',0)"
            ).lastrowid
            account = conn.execute(
                "INSERT INTO accounts (user_id,account_type,balance,created_at) VALUES (?,'checking',1000,0)",
                (user,),
            ).lastrowid
            alice = conn.execute(
                "INSERT INTO beneficiaries (user_id,name,bank,account_number,created_at) "
                "VALUES (?,'Alice Uwase','Bank of Kigali','400100200300',0)",
                (user,),
            ).lastrowid
        with patch.object(banking, "render", side_effect=lambda *a, **kw: HTMLResponse("result")), \
                patch.object(banking, "log_audit"), patch.object(core, "log_audit"):
            yield {"user": {"id": user}, "account": account, "alice": alice}


def _transfer_intent(bank, amount="10.00"):
    scope = {"from_account": bank["account"], "beneficiary_id": bank["alice"],
             "amount": amount, "currency": "USD"}
    intent_id = core.create_poia_intent(
        action="transfer", scope=scope,
        context={"rp_id": "poia-demo-bank", "user_id": bank["user"]["id"]},
    )
    return core.poia_store.intents[intent_id].intent_body


def _limit_intent(bank, new_limit="5000"):
    scope = {"account_id": bank["account"], "new_daily_limit": new_limit, "currency": "USD"}
    intent_id = core.create_poia_intent(
        action="limit_change", scope=scope,
        context={"rp_id": "poia-demo-bank", "user_id": bank["user"]["id"]},
    )
    return core.poia_store.intents[intent_id].intent_body


# ---------------------------------------------------------------- M4: what is shown

def test_transfer_shows_exactly_what_the_digest_covers(bank):
    intent = _transfer_intent(bank)
    (commitment,) = intent["context"]["referent_commitments"]
    scope = intent["scope"]
    assert commitment["content"] == {"name": "Alice Uwase", "bank": "Bank of Kigali",
                                     "account_number": "400100200300"}
    assert (scope["beneficiary_name"], scope["beneficiary_bank"], scope["beneficiary_account_number"]) == (
        "Alice Uwase", "Bank of Kigali", "400100200300")
    assert commitment["content_sha256"] == hashlib.sha256(canonical_json(commitment["content"])).hexdigest()
    with db.db_connect() as conn:
        live = conn.execute("SELECT * FROM beneficiaries WHERE id=?", (bank["alice"],)).fetchone()
    assert commitment["content_sha256"] == content_digest("beneficiary", live)
    shown = dict(render_intent_fields(intent["action"], scope, intent["context"]))
    assert shown["Beneficiary name"] == "Alice Uwase"
    assert shown["Beneficiary bank"] == "Bank of Kigali"
    assert shown["Beneficiary account number"] == "400100200300"
    assert (shown["Amount"], shown["Currency"]) == ("10.00", "USD")


def test_same_name_payees_are_shown_differently(bank):
    with db.db_connect() as conn:
        other = conn.execute(
            "INSERT INTO beneficiaries (user_id,name,bank,account_number,created_at) "
            "VALUES (?,'Alice Uwase','Equity Bank','700800900',0)",
            (bank["user"]["id"],),
        ).lastrowid
    first = _transfer_intent(bank)
    second = core.poia_store.intents[core.create_poia_intent(
        action="transfer",
        scope={"from_account": bank["account"], "beneficiary_id": other, "amount": "10.00", "currency": "USD"},
        context={"rp_id": "poia-demo-bank", "user_id": bank["user"]["id"]},
    )].intent_body
    show = lambda i: render_intent_fields(i["action"], i["scope"], i["context"])  # noqa: E731
    assert [f for f in show(first) if f[0].startswith("Beneficiary")] != \
        [f for f in show(second) if f[0].startswith("Beneficiary")]


def test_limit_change_shows_account_current_limit_and_currency(bank):
    intent = _limit_intent(bank)
    scope = intent["scope"]
    assert scope["account"] == f"Checking account #{bank['account']}"
    assert scope["current_daily_limit"] == "10000.00"
    assert scope["new_daily_limit"] == "5000.00"
    shown = dict(render_intent_fields(intent["action"], scope, intent["context"]))
    assert shown["New daily limit"] == "5,000.00 USD"
    assert shown["Current daily limit"] == "10,000.00 USD"
    assert shown["Account status"] == "active"


# ---------------------------------------------------------------- agreed value is committed

def test_commitment_is_the_agreed_value_not_a_later_read(bank):
    scope = {"from_account": bank["account"], "beneficiary_id": bank["alice"], "amount": "10.00", "currency": "USD"}
    context = {"rp_id": "poia-demo-bank", "user_id": bank["user"]["id"]}
    reason, agreed = commitment_confinement.agreed_commitment(action="transfer", scope=scope, context=context)
    assert reason is None
    # The primary record is rewritten after the roots agreed.
    with db.db_connect() as conn:
        conn.execute("UPDATE beneficiaries SET account_number='999999', version=version+1 WHERE id=?",
                     (bank["alice"],))
    (from_agreed,) = core.compute_referent_commitments("transfer", scope, agreed=agreed)
    assert from_agreed["content"]["account_number"] == "400100200300"
    assert from_agreed["version"] == 1
    # A fresh read would have committed the rewritten value; execution then refuses
    # the agreed commitment because the live record no longer matches it.
    (fresh,) = core.compute_referent_commitments("transfer", scope)
    assert fresh["content"]["account_number"] == "999999"
    body = {"action": "transfer", "scope": scope, "context": {**context, "referent_commitments": [from_agreed]}}
    assert core.verify_referent_commitments(body) == "referent_version_mismatch"


def test_roots_disagree_on_a_version_change_alone(bank):
    scope = {"from_account": bank["account"], "beneficiary_id": bank["alice"], "amount": "10.00", "currency": "USD"}
    context = {"rp_id": "poia-demo-bank", "user_id": bank["user"]["id"]}
    original = commitment_confinement._root_b_canonical
    with patch.object(commitment_confinement, "_root_b_canonical",
                      side_effect=lambda a, s, c: {**original(a, s, c), "to": {**original(a, s, c)["to"], "version": 2}}):
        reason, agreed = commitment_confinement.agreed_commitment(action="transfer", scope=scope, context=context)
    assert reason == "commitment_root_disagreement" and agreed is None


# ---------------------------------------------------------------- granularity

def test_benign_update_to_unprojected_fields_does_not_reject(bank):
    transfer = _transfer_intent(bank)
    limit = _limit_intent(bank)
    with db.db_connect() as conn:
        conn.execute("UPDATE beneficiaries SET last_used_at=123, updated_at=456 WHERE id=?", (bank["alice"],))
        conn.execute("UPDATE accounts SET balance=balance+500 WHERE id=?", (bank["account"],))
    assert core.verify_referent_commitments(transfer) is None
    assert core.verify_referent_commitments(limit) is None


def test_update_to_a_projected_field_rejects(bank):
    transfer = _transfer_intent(bank)
    with db.db_connect() as conn:
        conn.execute("UPDATE beneficiaries SET bank='Other Bank', version=version+1 WHERE id=?", (bank["alice"],))
    assert core.verify_referent_commitments(transfer) == "referent_version_mismatch"


def test_projected_change_without_version_bump_is_still_caught(bank):
    transfer = _transfer_intent(bank)
    with db.db_connect() as conn:
        conn.execute("UPDATE beneficiaries SET account_number='111' WHERE id=?", (bank["alice"],))
    assert core.verify_referent_commitments(transfer) == "referent_state_mismatch"


def test_two_pending_transfers_to_one_payee_both_execute(bank):
    first, second = _transfer_intent(bank, "10.00"), _transfer_intent(bank, "20.00")
    assert banking.execute_transfer(None, bank["user"], first).status_code == 200
    with db.db_connect() as conn:
        assert conn.execute("SELECT last_used_at FROM beneficiaries WHERE id=?", (bank["alice"],)).fetchone()[0]
    assert banking.execute_transfer(None, bank["user"], second).status_code == 200
    with db.db_connect() as conn:
        assert conn.execute("SELECT count(*) FROM transactions").fetchone()[0] == 2


def test_projection_is_one_definition():
    row = {"name": "A", "bank": "B", "account_number": "1", "version": 9, "last_used_at": 5}
    assert project("beneficiary", row) == {"name": "A", "bank": "B", "account_number": "1"}
    assert content_digest("beneficiary", row) == content_digest("beneficiary", {**row, "last_used_at": 6})
    assert content_digest("beneficiary", row) != content_digest("beneficiary", {**row, "bank": "C"})


# ---------------------------------------------------------------- the update path is signed

def test_edit_through_the_normal_path_needs_a_signature(bank):
    request = type("R", (), {"session": {}, "url": type("U", (), {"path": "/"})()})()
    with patch.object(banking, "get_current_user", return_value={"id": bank["user"]["id"], "role": "user"}), \
            patch.object(banking, "admin_guard", return_value=None), \
            patch.object(banking, "poia_required", return_value=True):
        response = banking.beneficiary_edit_submit(
            request, bank["alice"], name="Mallory", bank="Other Bank",
            account_number="555000555", confirm_account_number="555000555",
        )
    assert response.status_code in (302, 303)  # redirected to approval, not executed
    with db.db_connect() as conn:
        row = conn.execute("SELECT name, bank, account_number, version FROM beneficiaries WHERE id=?",
                           (bank["alice"],)).fetchone()
    assert tuple(row) == ("Alice Uwase", "Bank of Kigali", "400100200300", 1)
    pending = [i for i in core.poia_store.intents.values()
               if i.intent_body.get("action") == "beneficiary_edit"
               and i.intent_body["scope"].get("account_number") == "555000555"]
    assert pending, "the edit must wait as an intent for the user's signature"



# ---------------------------------------------------------------- the refusal is audited

_REAL_LOG_AUDIT = core.log_audit  # captured before the fixture replaces it


def test_commitment_refusal_survives_the_rollback_in_the_audit_log(bank):
    scope = {"from_account": bank["account"], "beneficiary_id": bank["alice"], "amount": "10.00", "currency": "USD"}
    original = commitment_confinement._root_b_canonical
    disagree = lambda a, s, c: {**original(a, s, c), "to": {**original(a, s, c)["to"], "version": 9}}  # noqa: E731
    with patch.object(commitment_confinement, "_root_b_canonical", side_effect=disagree), \
            patch.object(core, "log_audit", _REAL_LOG_AUDIT), patch.object(core, "log_poia_event"):
        with pytest.raises(core.PoIACommitmentError):
            core.create_poia_intent(action="transfer", scope=scope,
                                    context={"rp_id": "poia-demo-bank", "user_id": bank["user"]["id"]})
    with db.db_connect() as conn:
        rows = conn.execute("SELECT details FROM audit_logs WHERE action='commitment_confinement_refused'").fetchall()
    assert [r[0] for r in rows] == ["action=transfer reason=commitment_root_disagreement"]


def test_a_report_without_canonical_form_is_refused_not_raised(bank):
    scope = {"from_account": bank["account"], "beneficiary_id": bank["alice"], "amount": "10.00", "currency": "USD"}
    context = {"rp_id": "poia-demo-bank", "user_id": bank["user"]["id"]}
    bad = lambda a, s, c: {**s, "currency": None, "amount": 10.0}  # noqa: E731  (money without a currency)
    with patch.object(commitment_confinement, "_root_b_canonical", side_effect=bad):
        assert commitment_confinement.agreed_commitment(action="transfer", scope=scope, context=context) == (
            "commitment_report_noncanonical", None)


def test_display_shows_content_not_identifiers(bank):
    """A person can check a payee's name, bank and account number, not its database id,
    and recognises the name they signed in with, not their user id."""
    intent = _transfer_intent(bank)
    shown = dict(render_intent_fields(intent["action"], intent["scope"], intent["context"],
                                      principal_name="alice@bank.test"))
    assert "Beneficiary id" not in shown
    assert shown["Beneficiary name"] == "Alice Uwase"
    assert shown["Authorizing user"] == "alice@bank.test"
    assert shown["From account"] == f"#{bank['account']}"
    limit = _limit_intent(bank)
    shown = dict(render_intent_fields(limit["action"], limit["scope"], limit["context"]))
    assert "Account id" not in shown and shown["Account"] == f"Checking account #{bank['account']}"
    assert shown["Authorizing user"] == str(bank["user"]["id"])  # no name passed: the identifier


def test_thousands_separators_leave_other_values_alone():
    from app.presentation import group_thousands
    assert group_thousands("1000000.00") == "1,000,000.00"
    assert group_thousands("150.00") == "150.00"
    assert group_thousands("-1234") == "-1,234"
    assert group_thousands("12a") == "12a"
