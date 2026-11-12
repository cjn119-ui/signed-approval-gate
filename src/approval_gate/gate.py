"""The approval gate: decide a request with a signature, and report which stored decisions can still be trusted."""

from __future__ import annotations

import json

from . import auth
from .canon import canonical_json, iso, parse_ts
from .errors import GateError
from .ledger import Ledger

# Identities of automated actors. They may never be approvers, even if someone enrolls a key under one of these names.
AGENT_IDS = frozenset({"chief", "builder", "research", "reviewer", "data", "fixer", "main", "claude", "codex", "assistant", "agent", "bot", "system",
                       "service", "cron", "scheduler", "gate"})
APPROVAL_MAX_AGE_DAYS = 30
SUPERSEDED_BY = "gate:superseded"


def decide(ledger: Ledger, item_id: str, decision: str, principal: str, signature: str, note: str, now) -> dict:
    """Record a human decision. Authorised only by a valid signature, from a configured private key held off this host, over THIS request's content."""
    if decision not in ("approve", "reject"):
        raise GateError("usage", "decision must be approve or reject")
    if (principal or "").strip().lower() in AGENT_IDS:
        raise GateError("not_an_approver", f"{principal!r} is an agent identity")
    item = ledger.get(item_id)
    if item["status"] != "proposed":
        raise GateError("already_decided", f"item {item_id} is already {item['status']}", exit_code=1)
    if (parse_ts(now) - parse_ts(item["created_at"])).total_seconds() > APPROVAL_MAX_AGE_DAYS * 86400:
        raise GateError("approval_expired", f"item {item_id} is older than {APPROVAL_MAX_AGE_DAYS} days; the evidence behind it is stale - re-issue it", exit_code=1)
    challenge = auth.decision_challenge(item, decision)
    auth.verify(challenge, signature, principal, ledger.path)
    proof = canonical_json({"principal": principal, "decision": decision, "challenge": challenge, "signature": signature})
    status = "approved" if decision == "approve" else "rejected"
    # Single-use: only a still-proposed row can be decided, checked in the same statement that writes the decision.
    cur = ledger.db.execute("UPDATE approvals SET status=?, decided_at=?, decided_by=?, decision_proof=? WHERE item_id=? AND status='proposed'",
                            (status, iso(now), f"{principal} (signed)", proof, item_id))
    if cur.rowcount != 1:
        raise GateError("already_decided", f"item {item_id} was decided concurrently", exit_code=1)
    return {"item_id": item_id, "status": status, "decided_by": principal, "authenticated": True, "note": (note or "")[:200]}


def supersede(ledger: Ledger, item_id: str, now) -> bool:
    """The gate withdrawing its own stale request. This is a rejection, never an approval, so it needs no human signature."""
    cur = ledger.db.execute("UPDATE approvals SET status='rejected', decided_at=?, decided_by=? WHERE item_id=? AND status='proposed'",
                            (iso(now), SUPERSEDED_BY, item_id))
    return cur.rowcount == 1


def verified_status(ledger: Ledger, row: dict) -> str:
    """A request's status as it may be TRUSTED. `approved` / `rejected` count only if the stored signed proof still verifies against the
    CURRENT signer list and still describes the row as it is now. A row edited in the ledger without a valid signature is downgraded to `unverified`."""
    status = row["status"]
    if status == "rejected" and str(row["decided_by"] or "") == SUPERSEDED_BY:
        return status                                   # a withdrawal is not a human decision; it can only ever deny
    if status not in ("approved", "rejected"):
        return status
    try:
        proof = json.loads(row["decision_proof"] or "{}")
        item = ledger.get(row["item_id"])
        expected = auth.decision_challenge({**item, "status": "proposed"}, proof.get("decision", ""))
        # The row still says what the approver signed (content unchanged) AND the status is the signed decision.
        ok = proof.get("challenge") == expected and status == {"approve": "approved", "reject": "rejected"}.get(proof.get("decision"))
        if ok:
            if str(proof.get("principal", "")).strip().lower() in AGENT_IDS:
                ok = False
            else:
                auth.verify(proof["challenge"], proof["signature"], proof["principal"], ledger.path)
    except (GateError, ValueError, KeyError, TypeError):
        ok = False
    return status if ok else "unverified"


def trusted_approvals(ledger: Ledger, source: str | None = None) -> list[dict]:
    """Requests as downstream code may rely on them: every status has passed `verified_status`."""
    sql, args = "SELECT * FROM approvals", ()
    if source:
        sql, args = sql + " WHERE source=?", (source,)
    return [{"item_id": r["item_id"], "title": r["title"], "status": verified_status(ledger, r), "decided_by": r["decided_by"]}
            for r in ledger.rows(sql + " ORDER BY created_at, item_id", args)]


def is_approved(ledger: Ledger, item_id: str) -> bool:
    """The only question an executor should ask before acting."""
    return verified_status(ledger, ledger.get(item_id)) == "approved"
