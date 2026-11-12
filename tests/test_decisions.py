import base64

import pytest

from approval_gate import auth, gate
from approval_gate.errors import GateError
from conftest import NOW, make_item


def code(exc_info):
    return exc_info.value.code


def test_valid_signature_approves_and_stores_the_proof(ledger, item, sign):
    sig = sign(auth.decision_challenge(item, "approve"))
    out = gate.decide(ledger, item["item_id"], "approve", "owner", sig, "ok", NOW)
    assert out["status"] == "approved" and out["authenticated"]
    row = ledger.get(item["item_id"])
    assert row["decided_by"] == "owner (signed)" and sig in row["decision_proof"]
    assert gate.is_approved(ledger, item["item_id"])


def test_reject_is_a_signed_decision_too(ledger, item, sign):
    gate.decide(ledger, item["item_id"], "reject", "owner", sign(auth.decision_challenge(item, "reject")), "", NOW)
    assert gate.verified_status(ledger, ledger.get(item["item_id"])) == "rejected" and not gate.is_approved(ledger, item["item_id"])


# ---- agents -------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["chief", "Chief", "  CLAUDE ", "codex", "system", "gate", "bot"])
def test_agent_names_are_refused_even_with_a_valid_enrolled_signature(ledger, item, sign, name):
    # 'chief' IS enrolled in allowed_signers and signs validly; the refusal must not depend on the signature failing.
    sig = sign(auth.decision_challenge(item, "approve"), who="chief")
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "approve", name, sig, "", NOW)
    assert code(e) == "not_an_approver" and "agent identity" in str(e.value)
    assert ledger.get(item["item_id"])["status"] == "proposed"


def test_unknown_decision_word_is_a_usage_error(ledger, item, sign):
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "maybe", "owner", sign("x"), "", NOW)
    assert code(e) == "usage"


# ---- forged and malformed signatures -----------------------------------------------------------------------------------------
def test_signature_from_a_key_that_is_not_enrolled_is_refused(ledger, item, sign):
    sig = sign(auth.decision_challenge(item, "approve"), who="mallory")
    with pytest.raises(GateError) as e:                                   # mallory claims to be the owner
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "bad_signature"
    with pytest.raises(GateError) as e:                                   # mallory under her own name has no entry at all
        gate.decide(ledger, item["item_id"], "approve", "mallory", sig, "", NOW)
    assert code(e) == "not_an_approver"
    assert ledger.get(item["item_id"])["status"] == "proposed"


@pytest.mark.parametrize("sig", ["", "!!!not base64!!!", base64.b64encode(b"garbage").decode(), base64.b64encode(b"A" * 5000).decode(),
                                 base64.b64encode(b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n").decode()])
def test_malformed_or_forged_signatures_are_refused(ledger, item, sig):
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "bad_signature"
    assert ledger.get(item["item_id"])["status"] == "proposed"


def test_a_signature_in_another_namespace_is_refused(ledger, item, sign):
    sig = sign(auth.decision_challenge(item, "approve"), namespace="some-other-service")
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "bad_signature"


def test_an_approve_signature_cannot_be_used_to_reject_or_the_reverse(ledger, item, sign):
    sig = sign(auth.decision_challenge(item, "approve"))
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "reject", "owner", sig, "", NOW)
    assert code(e) == "bad_signature"


def test_a_signature_over_a_hand_edited_challenge_is_refused(ledger, item, sign):
    forged_item = dict(item, risk="low")                                  # a different challenge than the gate will compute
    sig = sign(auth.decision_challenge(forged_item, "approve"))
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "bad_signature"


@pytest.mark.parametrize("principal", ["", " ", "owner extra", "own'er", 'ow"ner'])
def test_principal_must_be_a_single_clean_token(ledger, item, sign, principal):
    with pytest.raises(GateError):
        gate.decide(ledger, item["item_id"], "approve", principal, sign(auth.decision_challenge(item, "approve")), "", NOW)


# ---- fail closed ------------------------------------------------------------------------------------------------------------------
def test_no_signers_file_means_nobody_can_decide(ledger, item, sign, tmp_path, monkeypatch):
    sig = sign(auth.decision_challenge(item, "approve"))
    (tmp_path / "allowed_signers").write_text("# empty\n")
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "not_an_approver"
    (tmp_path / "allowed_signers").unlink()
    with pytest.raises(GateError):
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)


def test_the_shipped_signers_file_is_empty(tmp_path, monkeypatch):
    monkeypatch.delenv("APPROVAL_GATE_ALLOW_SIGNER_OVERRIDE")
    assert auth.principals() == []                                         # fail-closed by default


# ---- replay ------------------------------------------------------------------------------------------------------------------------
def test_a_signed_decision_cannot_be_replayed_against_another_item(ledger, sign):
    a, b = make_item(ledger, 1), make_item(ledger, 2)
    sig = sign(auth.decision_challenge(a, "approve"))
    with pytest.raises(GateError) as e:
        gate.decide(ledger, b["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "bad_signature" and ledger.get(b["item_id"])["status"] == "proposed"


def test_a_signed_decision_is_invalid_after_the_item_content_changes(ledger, item, sign):
    sig = sign(auth.decision_challenge(item, "approve"))
    ledger.db.execute("UPDATE approvals SET evidence_json='{\"build\":43}' WHERE item_id=?", (item["item_id"],))
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "bad_signature" and ledger.get(item["item_id"])["status"] == "proposed"


def test_a_decision_is_single_use(ledger, item, sign):
    sig = sign(auth.decision_challenge(item, "approve"))
    gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    with pytest.raises(GateError) as e:                                    # the very same valid signature, again
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "already_decided"
    with pytest.raises(GateError) as e:                                    # and a fresh signature for the opposite decision
        gate.decide(ledger, item["item_id"], "reject", "owner", sign(auth.decision_challenge(item, "reject")), "", NOW)
    assert code(e) == "already_decided" and ledger.get(item["item_id"])["status"] == "approved"


def test_the_write_itself_is_conditional_on_the_item_still_being_proposed(ledger, item, sign, monkeypatch):
    sig = sign(auth.decision_challenge(item, "approve"))
    real = ledger.get
    def stale_get(item_id):                                                # a concurrent decider wins the race after our read
        row = real(item_id)
        ledger.db.execute("UPDATE approvals SET status='rejected', decided_by='someone-else' WHERE item_id=?", (item_id,))
        return row
    monkeypatch.setattr(ledger, "get", stale_get)
    with pytest.raises(GateError) as e:
        gate.decide(ledger, item["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "already_decided"
    monkeypatch.undo()
    assert real(item["item_id"])["decided_by"] == "someone-else"


def test_stale_requests_expire(ledger, sign):
    old = ledger.propose("deploy-bot", "Old", "r", {}, "low", "2026-01-01T00:00:00Z")
    sig = sign(auth.decision_challenge(old, "approve"))
    with pytest.raises(GateError) as e:
        gate.decide(ledger, old["item_id"], "approve", "owner", sig, "", NOW)
    assert code(e) == "approval_expired"


def test_unknown_item(ledger, sign):
    with pytest.raises(GateError) as e:
        gate.decide(ledger, "apr-nope", "approve", "owner", sign("x"), "", NOW)
    assert code(e) == "unknown_item"
