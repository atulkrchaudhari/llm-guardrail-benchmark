"""Append-only, hash-chained decision log.

Each record stores the SHA-256 hash of the record before it. Changing or
removing any record breaks every hash after it, so tampering is detectable
by anyone who holds the file and a trusted copy of the last hash.

Maps to MITRE ATLAS mitigation AML.M0024 (AI Telemetry Logging).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def _digest(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _record(line: str) -> dict | None:
    """One line of a log as a record, or None when the line is not a JSON object."""
    try:
        record = json.loads(line)
    except ValueError:
        return None
    return record if isinstance(record, dict) else None


class EvidenceLog:
    """Writes one JSON record per guardrail decision."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._prev = GENESIS
        # True when an existing file stops without a line break after its last record.
        self._unterminated = False
        if self.path.exists():
            text = self.path.read_text(encoding="utf-8")
            lines = text.splitlines()
            if lines:
                last = _record(lines[-1])
                if last is None or not isinstance(last.get("hash"), str):
                    raise ValueError(
                        f"cannot resume {self.path}: line {len(lines)} is not a record with a hash. "
                        "Check the file with verify_chain before writing to it."
                    )
                self._prev = last["hash"]
                self._unterminated = not text.endswith("\n")

    @property
    def head(self) -> str:
        """Hash of the latest record. Anchor this somewhere the log's owner cannot edit."""
        return self._prev

    def write(
        self,
        *,
        principal: str,
        agent: str,
        stage: str,
        decision: str,
        reason: str = "",
        parent_agent: str | None = None,
        requested_scope: str | None = None,
        granted_scope: str | None = None,
        policy_version: str = "unversioned",
        **extra: str,
    ) -> dict:
        body = {
            "prev": self._prev,
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "principal": principal,
            "agent": agent,
            "parent_agent": parent_agent,
            "stage": stage,
            "decision": decision,
            "reason": reason,
            "requested_scope": requested_scope,
            "granted_scope": granted_scope,
            "policy_version": policy_version,
            **extra,
        }
        record = {**body, "hash": _digest(body)}
        with self.path.open("a", encoding="utf-8") as handle:
            # Start a new line first, so the record does not join the one before it.
            handle.write(("\n" if self._unterminated else "") + json.dumps(record) + "\n")
        self._unterminated = False
        self._prev = record["hash"]
        return record


def verify_chain(path: str | Path, expected_head: str | None = None) -> tuple[bool, str]:
    """Check every link in the chain. Returns (ok, message).

    A line that is not a JSON object is a finding like any other, reported with
    its line number. A file that cannot be read raises ``OSError``, and one
    that is not UTF-8 text raises ``UnicodeDecodeError``.
    """
    prev = GENESIS
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        record = _record(line)
        if record is None:
            what = "is empty" if not line.strip() else "is not a JSON object"
            return False, f"record {number}: the line {what}"
        claimed = record.pop("hash", None)
        if not isinstance(claimed, str):
            return False, f"record {number}: has no hash"
        if record.get("prev") != prev:
            return False, f"record {number}: does not link to the record before it"
        if _digest(record) != claimed:
            return False, f"record {number}: content does not match its hash"
        prev = claimed
    if expected_head is not None and prev != expected_head:
        return False, "chain is intact but its head does not match the expected hash (records removed or replaced)"
    return True, f"{len(lines)} records verified"
