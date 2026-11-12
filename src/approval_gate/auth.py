"""Signature verification for human decisions.

A decision is valid only with an SSH signature (`ssh-keygen -Y sign -n approval-gate`) over a *challenge* that names the exact object being decided
(its id, the decision, and a hash of the content the approver was shown), made by a private key that is NOT on this host. The matching public keys
live in an `allowed_signers` file (ssh format). Agents and the service account hold no such key and cannot forge a signature. A replayed signature
fails because the object it names has changed: a decided item is no longer `proposed`, and an edited item has a different content hash.

Fail-closed: no signers file, an empty one, or no matching key means nobody can decide.
"""

from __future__ import annotations

import base64
import os
import subprocess
import tempfile
from pathlib import Path

from .canon import canonical_json, sha256_hex
from .errors import GateError

NAMESPACE = "approval-gate"
CHALLENGE_PREFIX = "approval-gate/v1\n"
MAX_SIG_BYTES = 4096
ROOT = Path(__file__).resolve().parents[2]

# A root-owned file the service user cannot rewrite. When it exists it is the ONLY source of trust.
SYSTEM_SIGNERS = Path("/etc/approval-gate/allowed_signers")


def signers_path(ledger_path: str | os.PathLike | None = None) -> Path:
    """Where the trusted public keys live.

    * A pinned system file, if present, always wins and cannot be overridden.
    * Otherwise APPROVAL_GATE_ALLOWED_SIGNERS may point elsewhere, but only with APPROVAL_GATE_ALLOW_SIGNER_OVERRIDE=1 and only for a ledger that is
      provably not the production ledger (APPROVAL_GATE_PRODUCTION_LEDGER). Tests and demos use this; production never honours it.
    * Otherwise the repository file `config/allowed_signers` (empty by default: fail-closed).
    """
    if SYSTEM_SIGNERS.is_file():
        return SYSTEM_SIGNERS
    if os.environ.get("APPROVAL_GATE_ALLOW_SIGNER_OVERRIDE") == "1" and os.environ.get("APPROVAL_GATE_ALLOWED_SIGNERS") and not _is_production(ledger_path):
        return Path(os.environ["APPROVAL_GATE_ALLOWED_SIGNERS"])
    return ROOT / "config" / "allowed_signers"


def _is_production(ledger_path) -> bool:
    """A ledger counts as production unless it is provably elsewhere. Compared by file identity, not spelling (symlinks, `..`, case-folding);
    any doubt means production."""
    prod = os.environ.get("APPROVAL_GATE_PRODUCTION_LEDGER")
    if not ledger_path:
        return True                                     # cannot tell: fail closed
    if not prod:
        return False                                    # no production ledger configured: nothing to protect
    try:
        a, b = Path(ledger_path), Path(prod)
        if a.resolve() == b.resolve() or (a.exists() and b.exists() and os.path.samefile(a, b)):
            return True
    except OSError:
        return True
    return False


def principals(ledger_path=None) -> list[str]:
    p = signers_path(ledger_path)
    try:
        return sorted({ln.split()[0] for ln in p.read_text().splitlines() if ln.strip() and not ln.lstrip().startswith("#")})
    except OSError:
        return []


def evidence_sha(item: dict) -> str:
    """Hash of everything the approver is shown as the justification."""
    return sha256_hex([item["title"], item["rationale"], item["evidence_json"]])[:32]


def decision_challenge(item: dict, decision: str) -> str:
    """What the approver signs: the object's identity AND the content they were shown."""
    return CHALLENGE_PREFIX + canonical_json({
        "action": "decide", "item_id": item["item_id"], "decision": decision, "status": item["status"], "title": item["title"],
        "risk": item["risk"], "source": item["source"], "evidence_sha": evidence_sha(item), "created_at": item["created_at"]})


def verify(challenge: str, signature_b64: str, principal: str, ledger_path=None) -> None:
    """Raise GateError unless `signature_b64` (base64 of the armored SSH signature) is a valid signature of `challenge` by `principal`'s allowed key."""
    principal = (principal or "").strip()
    if not principal or any(c in principal for c in " \t\n\"'"):
        raise GateError("not_an_approver", "no valid principal given")
    enrolled = principals(ledger_path)
    if principal not in enrolled:
        raise GateError("not_an_approver", f"{principal!r} has no key in the allowed signers ({len(enrolled)} principals configured)")
    try:
        sig = base64.b64decode((signature_b64 or "").encode(), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise GateError("bad_signature", "signature is not valid base64") from exc
    if not sig or len(sig) > MAX_SIG_BYTES:
        raise GateError("bad_signature", "signature missing or too large")
    with tempfile.TemporaryDirectory() as d:
        sf = Path(d) / "sig"
        sf.write_bytes(sig)
        try:
            p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers_path(ledger_path)), "-I", principal, "-n", NAMESPACE, "-s", str(sf)],
                               input=challenge.encode(), capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            raise GateError("bad_signature", "ssh-keygen unavailable", exit_code=1) from exc
    if p.returncode != 0:
        raise GateError("bad_signature", f"signature does not verify for {principal!r} on this exact request")
