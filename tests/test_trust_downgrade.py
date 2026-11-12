import json

import pytest

from approval_gate import auth, gate
from conftest import NOW, make_item


def approve(ledger, item, sign):
    gate.decide(ledger, item["item_id"], "approve", "owner", sign(auth.decision_challenge(item, "approve")), "", NOW)
    return ledger.get(item["item_id"])


def test_a_directly_edited_status_without_a_signature_is_unverified(ledger, item):
    ledger.db.execute("UPDATE approvals SET status='approved', decided_by='owner (signed)' WHERE item_id=?", (item["item_id"],))
    assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "unverified"
    assert not gate.is_approved(ledger, item["item_id"])


def test_a_forged_proof_blob_is_unverified(ledger, item):
    forged = json.dumps({"principal": "owner", "decision": "approve", "challenge": auth.decision_challenge(item, "approve"), "signature": "AAAA"})
    ledger.db.execute("UPDATE approvals SET status='approved', decision_proof=? WHERE item_id=?", (forged, item["item_id"]))
    assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "unverified"


def test_editing_the_item_after_approval_downgrades_it(ledger, item, sign):
    approve(ledger, item, sign)
    for column, value in (("title", "Deploy build 99"), ("rationale", "Trust me"), ("evidence_json", "{}"), ("risk", "low")):
        ledger.db.execute(f"UPDATE approvals SET {column}=? WHERE item_id=?", (value, item["item_id"]))
        assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "unverified", column
        ledger.db.execute(f"UPDATE approvals SET {column}=? WHERE item_id=?", (item[column], item["item_id"]))     # restore
    assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "approved"


def test_flipping_an_approved_row_to_rejected_or_the_reverse_is_unverified(ledger, item, sign):
    approve(ledger, item, sign)
    ledger.db.execute("UPDATE approvals SET status='rejected' WHERE item_id=?", (item["item_id"],))
    assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "unverified"
    other = make_item(ledger, 2)
    gate.decide(ledger, other["item_id"], "reject", "owner", sign(auth.decision_challenge(other, "reject")), "", NOW)
    ledger.db.execute("UPDATE approvals SET status='approved' WHERE item_id=?", (other["item_id"],))
    assert gate.verified_status(ledger, ledger.get(other["item_id"])) == "unverified"


def test_a_proof_copied_from_another_item_does_not_verify(ledger, sign):
    a, b = make_item(ledger, 1), make_item(ledger, 2)
    row_a = approve(ledger, a, sign)
    ledger.db.execute("UPDATE approvals SET status='approved', decision_proof=? WHERE item_id=?", (row_a["decision_proof"], b["item_id"]))
    assert gate.verified_status(ledger, ledger.get(b["item_id"])) == "unverified"
    assert gate.is_approved(ledger, a["item_id"])


def test_revoking_the_approvers_key_downgrades_past_approvals(ledger, item, sign, tmp_path):
    approve(ledger, item, sign)
    assert gate.is_approved(ledger, item["item_id"])
    (tmp_path / "allowed_signers").write_text("# key revoked\n")
    assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "unverified"


def test_trusted_approvals_reports_every_status_through_the_check(ledger, sign):
    good, tampered, pending = make_item(ledger, 1), make_item(ledger, 2), make_item(ledger, 3)
    approve(ledger, good, sign)
    ledger.db.execute("UPDATE approvals SET status='approved' WHERE item_id=?", (tampered["item_id"],))
    got = {r["item_id"]: r["status"] for r in gate.trusted_approvals(ledger)}
    assert got == {good["item_id"]: "approved", tampered["item_id"]: "unverified", pending["item_id"]: "proposed"}
    assert [r["item_id"] for r in gate.trusted_approvals(ledger, source="nobody")] == []


def test_a_withdrawal_by_the_gate_is_trusted_but_can_only_ever_deny(ledger, item):
    assert gate.supersede(ledger, item["item_id"], NOW) and not gate.supersede(ledger, item["item_id"], NOW)
    assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "rejected"
    # Forging the withdrawal marker onto an APPROVED row must not launder it.
    other = make_item(ledger, 2)
    ledger.db.execute("UPDATE approvals SET status='approved', decided_by=? WHERE item_id=?", (gate.SUPERSEDED_BY, other["item_id"]))
    assert gate.verified_status(ledger, ledger.get(other["item_id"])) == "unverified"


def test_a_proof_naming_an_agent_principal_is_never_trusted(ledger, item, sign):
    # Even if an agent key were enrolled and signed, its approval does not count.
    sig = sign(auth.decision_challenge(item, "approve"), who="chief")
    proof = json.dumps({"principal": "chief", "decision": "approve", "challenge": auth.decision_challenge(item, "approve"), "signature": sig})
    ledger.db.execute("UPDATE approvals SET status='approved', decision_proof=? WHERE item_id=?", (proof, item["item_id"]))
    assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "unverified"


def test_proposing_identical_content_is_idempotent(ledger):
    a = ledger.propose("s", "t", "r", {"a": 1}, "low", NOW)
    b = ledger.propose("s", "t", "r", {"a": 1}, "low", NOW)
    assert a["item_id"] == b["item_id"] and len(ledger.rows("SELECT * FROM approvals")) == 1
