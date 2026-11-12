import json
from pathlib import Path

import pytest

from approval_gate import auth
from approval_gate.cli import main


def test_pinned_system_signers_file_wins_and_cannot_be_overridden(tmp_path, monkeypatch):
    pinned = tmp_path / "pinned"
    pinned.write_text("# pinned\n")
    monkeypatch.setattr(auth, "SYSTEM_SIGNERS", pinned)
    assert auth.signers_path(tmp_path / "scratch.sqlite") == pinned          # override env is set by the autouse fixture


def test_override_is_honoured_for_scratch_ledgers_only(tmp_path, monkeypatch):
    scratch, prod = tmp_path / "scratch.sqlite", tmp_path / "prod.sqlite"
    scratch.touch(), prod.touch()
    override = Path(auth.os.environ["APPROVAL_GATE_ALLOWED_SIGNERS"])
    monkeypatch.setenv("APPROVAL_GATE_PRODUCTION_LEDGER", str(prod))
    assert auth.signers_path(scratch) == override
    assert auth.signers_path(prod) != override                                # production never honours it
    link = tmp_path / "alias.sqlite"
    link.symlink_to(prod)
    assert auth.signers_path(link) != override                                # identity, not spelling
    assert auth.signers_path(tmp_path / ".." / tmp_path.name / "prod.sqlite") != override
    assert auth.signers_path(None) != override                                # cannot tell: fail closed


def test_override_needs_the_explicit_flag(tmp_path, monkeypatch):
    monkeypatch.delenv("APPROVAL_GATE_ALLOW_SIGNER_OVERRIDE")
    assert auth.signers_path(tmp_path / "x.sqlite") == auth.ROOT / "config" / "allowed_signers"


def test_challenge_binds_identity_decision_and_content(item):
    base = auth.decision_challenge(item, "approve")
    assert base.startswith("approval-gate/v1\n")
    assert base != auth.decision_challenge(item, "reject")
    for field in ("title", "rationale", "evidence_json", "risk", "created_at", "item_id", "source"):
        assert auth.decision_challenge(dict(item, **{field: item[field] + "x"}), "approve") != base, field


def test_cli_propose_challenge_sign_decide_status(tmp_path, capsys, sign, monkeypatch):
    monkeypatch.setenv("APPROVAL_GATE_NOW", "2026-11-01T12:00:00Z")
    db = str(tmp_path / "cli.sqlite")
    assert main(["--ledger", db, "propose", "--source", "bot", "--title", "Ship it", "--rationale", "tests pass", "--evidence", '{"n":1}', "--risk", "high"]) == 0
    item_id = json.loads(capsys.readouterr().out)["item_id"]
    assert main(["--ledger", db, "challenge", item_id, "--decision", "approve"]) == 0
    challenge = capsys.readouterr().out
    sigfile = tmp_path / "sig.txt"
    sigfile.write_text(sign(challenge))
    assert main(["--ledger", db, "decide", item_id, "--decision", "approve", "--principal", "claude", "--signature", f"@{sigfile}"]) == 2     # an agent name
    capsys.readouterr()
    assert main(["--ledger", db, "decide", item_id, "--decision", "approve", "--principal", "owner", "--signature", f"@{sigfile}"]) == 0
    capsys.readouterr()
    assert main(["--ledger", db, "decide", item_id, "--decision", "approve", "--principal", "owner", "--signature", f"@{sigfile}"]) == 1     # replay
    capsys.readouterr()
    assert main(["--ledger", db, "status"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["status"] == "approved"
