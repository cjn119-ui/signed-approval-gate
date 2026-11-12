"""End-to-end demo in a scratch directory: propose -> challenge -> sign (off-host key) -> decide -> tamper -> downgrade.

Requires ssh-keygen. The approver's private key is created here only to play the human; in real use it never touches the gate host.
"""

import base64
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from approval_gate import auth, gate
from approval_gate.ledger import Ledger

NOW = "2026-11-01T12:00:00Z"


def main():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        key = d / "owner_key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        pub = (d / "owner_key.pub").read_text().split()
        (d / "allowed_signers").write_text(f'owner namespaces="approval-gate" {pub[0]} {pub[1]}\n')
        os.environ.update(APPROVAL_GATE_ALLOW_SIGNER_OVERRIDE="1", APPROVAL_GATE_ALLOWED_SIGNERS=str(d / "allowed_signers"))

        ledger = Ledger(d / "approvals.sqlite")
        item = ledger.propose("deploy-bot", "Deploy build 42 to production", "All checks green; rollback tested.", {"build": 42, "checks": "green"}, "high", NOW)
        print("proposed :", item["item_id"], item["status"])

        # An agent tries to approve its own request:
        try:
            gate.decide(ledger, item["item_id"], "approve", "claude", "AAAA", "", NOW)
        except Exception as exc:
            print("agent    :", exc)

        challenge = auth.decision_challenge(item, "approve")
        sig = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", auth.NAMESPACE], input=challenge.encode(), capture_output=True, check=True).stdout
        print("decided  :", gate.decide(ledger, item["item_id"], "approve", "owner", base64.b64encode(sig).decode(), "", NOW))
        print("trusted  :", gate.is_approved(ledger, item["item_id"]))

        ledger.db.execute("UPDATE approvals SET title='Deploy build 99 to production' WHERE item_id=?", (item["item_id"],))
        print("tampered :", gate.verified_status(ledger, ledger.get(item["item_id"])), "(title edited after approval)")
        ledger.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
