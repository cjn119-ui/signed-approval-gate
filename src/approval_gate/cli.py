"""Command line. Exit status: 0 ok, 1 runtime refusal (already decided, expired), 2 usage / authorisation error."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import auth, gate
from .errors import GateError
from .ledger import Ledger


def _now():
    pinned = os.environ.get("APPROVAL_GATE_NOW")
    return pinned if pinned else datetime.now(timezone.utc).replace(microsecond=0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="approval-gate")
    ap.add_argument("--ledger", type=Path, default=Path(os.environ.get("APPROVAL_GATE_LEDGER", "approvals.sqlite")))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("propose", help="create an approval request")
    p.add_argument("--source", required=True)
    p.add_argument("--title", required=True)
    p.add_argument("--rationale", required=True)
    p.add_argument("--evidence", default="{}", help="JSON object")
    p.add_argument("--risk", default="medium")
    c = sub.add_parser("challenge", help="print the exact text the approver must sign")
    c.add_argument("item_id")
    c.add_argument("--decision", choices=("approve", "reject"), required=True)
    d = sub.add_parser("decide", help="record a signed decision")
    d.add_argument("item_id")
    d.add_argument("--decision", choices=("approve", "reject"), required=True)
    d.add_argument("--principal", required=True)
    d.add_argument("--signature", required=True, help="base64 of the armored ssh signature (or @file)")
    d.add_argument("--note", default="")
    sub.add_parser("status", help="list requests with their TRUSTED status")
    args = ap.parse_args(argv)

    ledger = Ledger(args.ledger)
    try:
        if args.cmd == "propose":
            item = ledger.propose(args.source, args.title, args.rationale, json.loads(args.evidence), args.risk, _now())
            print(json.dumps({"item_id": item["item_id"], "status": item["status"]}))
        elif args.cmd == "challenge":
            sys.stdout.write(auth.decision_challenge(ledger.get(args.item_id), args.decision))
        elif args.cmd == "decide":
            sig = Path(args.signature[1:]).read_text().strip() if args.signature.startswith("@") else args.signature
            print(json.dumps(gate.decide(ledger, args.item_id, args.decision, args.principal, sig, args.note, _now())))
        else:
            print(json.dumps(gate.trusted_approvals(ledger), indent=2))
    except GateError as exc:
        print(json.dumps({"error": exc.code, "message": exc.message}), file=sys.stderr)
        return exc.exit_code
    finally:
        ledger.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
