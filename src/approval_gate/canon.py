"""Canonical serialization and hashing: what gets signed must be byte-for-byte reproducible."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(data) -> str:
    if not isinstance(data, (bytes, bytearray)):
        data = data.encode("utf-8") if isinstance(data, str) else canonical_json(data).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def parse_ts(value) -> datetime:
    """ISO-8601 with a timezone -> aware UTC datetime."""
    if isinstance(value, datetime):
        dt = value
    else:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"timestamp must carry a timezone: {value!r}")
    return dt.astimezone(timezone.utc)


def iso(value) -> str:
    return parse_ts(value).strftime("%Y-%m-%dT%H:%M:%SZ")
