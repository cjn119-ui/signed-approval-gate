import base64
import shutil
import subprocess

import pytest

from approval_gate import auth
from approval_gate.ledger import Ledger

NOW = "2026-11-01T12:00:00Z"

if shutil.which("ssh-keygen") is None:                                  # pragma: no cover
    pytest.skip("ssh-keygen is required", allow_module_level=True)


@pytest.fixture
def ledger(tmp_path):
    lg = Ledger(tmp_path / "approvals.sqlite")
    yield lg
    lg.close()


@pytest.fixture
def keys(tmp_path):
    """Real ed25519 keys, exactly as ssh-keygen produces them: 'owner' (enrolled), 'mallory' (never enrolled), 'chief' (enrolled, but an agent name)."""
    out = {}
    for who in ("owner", "mallory", "chief"):
        k = tmp_path / f"key_{who}"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(k)], check=True, capture_output=True)
        out[who] = k
    lines = []
    for who in ("owner", "chief"):
        pub = (tmp_path / f"key_{who}.pub").read_text().split()
        lines.append(f'{who} namespaces="approval-gate" {pub[0]} {pub[1]}')
    (tmp_path / "allowed_signers").write_text("\n".join(lines) + "\n")
    return out


@pytest.fixture(autouse=True)
def _signers(tmp_path, monkeypatch, keys):
    monkeypatch.setenv("APPROVAL_GATE_ALLOWED_SIGNERS", str(tmp_path / "allowed_signers"))
    monkeypatch.setenv("APPROVAL_GATE_ALLOW_SIGNER_OVERRIDE", "1")
    monkeypatch.delenv("APPROVAL_GATE_PRODUCTION_LEDGER", raising=False)
    monkeypatch.setattr(auth, "SYSTEM_SIGNERS", tmp_path / "no_system_signers")     # a host that has the real root-owned file must not change what the tests exercise


@pytest.fixture
def sign(keys):
    def _sign(challenge, who="owner", namespace=auth.NAMESPACE):
        p = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(keys[who]), "-n", namespace], input=challenge.encode(), capture_output=True, check=True)
        return base64.b64encode(p.stdout).decode()
    return _sign


@pytest.fixture
def item(ledger):
    return ledger.propose("deploy-bot", "Deploy build 42", "Checks green; rollback tested.", {"build": 42}, "high", NOW)


def make_item(ledger, n, **kw):
    return ledger.propose("deploy-bot", f"Deploy build {n}", "Checks green.", kw.get("evidence", {"build": n}), "high", kw.get("now", NOW))
