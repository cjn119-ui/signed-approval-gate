"""SQLite ledger of approval requests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .canon import canonical_json, iso, sha256_hex
from .errors import GateError

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
  item_id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  title TEXT NOT NULL,
  rationale TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  risk TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed',
  created_at TEXT NOT NULL,
  decided_at TEXT,
  decided_by TEXT,
  decision_proof TEXT
);
"""


class Ledger:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def one(self, sql: str, args=()) -> dict | None:
        r = self.db.execute(sql, args).fetchone()
        return dict(r) if r else None

    def rows(self, sql: str, args=()) -> list[dict]:
        return [dict(r) for r in self.db.execute(sql, args)]

    def get(self, item_id: str) -> dict:
        item = self.one("SELECT * FROM approvals WHERE item_id=?", (item_id,))
        if not item:
            raise GateError("unknown_item", f"no approval request {item_id!r}")
        return item

    def propose(self, source: str, title: str, rationale: str, evidence: dict, risk: str, now) -> dict:
        """Create a request. Idempotent: the id is derived from the content, so re-proposing identical content returns the same item."""
        for name, v in (("source", source), ("title", title), ("rationale", rationale), ("risk", risk)):
            if not isinstance(v, str) or not v.strip():
                raise GateError("usage", f"{name} must be a non-empty string")
        evidence_json = canonical_json(evidence)
        created = iso(now)
        item_id = "apr-" + sha256_hex([source, title, rationale, evidence_json, risk, created])[:12]
        self.db.execute("INSERT OR IGNORE INTO approvals (item_id, source, title, rationale, evidence_json, risk, created_at) VALUES (?,?,?,?,?,?,?)",
                        (item_id, source, title, rationale, evidence_json, risk, created))
        return self.get(item_id)
