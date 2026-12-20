#!/usr/bin/env python3
"""Store proposals, decisions and wake conditions in SQLite.

A content-addressed store retains payloads by SHA-256 digest. The audit log
links each entry to its predecessor, starting with 64 zeroes. Replay checks
the current heads and wake queue against recorded transitions.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "centaur-verified-ledger-v2"
GENESIS_HASH = "0" * 64


def _utc_now() -> str:
    """Read the current time for a ledger entry.

    Returns:
        UTC timestamp in ISO 8601 format with a trailing Z.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canon(obj: Any) -> bytes:
    """Serialize data for reproducible ledger hashes.

    Args:
        obj: Metadata or audit entry to serialize.

    Returns:
        Compact UTF-8 JSON bytes with sorted keys.

    Raises:
        TypeError: A value cannot be encoded as JSON.
        ValueError: The object contains a cycle or non-finite number.
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _sha256(data: bytes) -> str:
    """Compute a ledger digest.

    Args:
        data: Payload or serialized entry to hash.

    Returns:
        Lowercase hexadecimal SHA-256 digest.
    """
    return hashlib.sha256(data).hexdigest()


class LedgerIntegrityError(RuntimeError):
    """Report a missing blob or a mismatch in its length or digest."""


class VerifiedLedger:
    """Track accepted versions, rejected proposals and pending work.

    Attributes:
        db_path: Path to the SQLite database.
        _conn: Open SQLite connection used for reads and transactions.
    """

    def __init__(self, db_path: Path | str) -> None:
        """Open the database and initialize its tables.

        Args:
            db_path: SQLite file path whose parent directories may be
                created.

        Raises:
            OSError: A parent directory cannot be created.
            sqlite3.Error: The database cannot be opened or initialized.
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def _init_schema(self) -> None:
        """Create any missing blob, audit, head and queue tables.

        Raises:
            sqlite3.Error: Schema creation fails.
        """
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cas_blobs (
                    digest TEXT PRIMARY KEY,
                    payload BLOB NOT NULL,
                    byte_len INTEGER NOT NULL,
                    created_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_chain (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    item_key TEXT NOT NULL,
                    blob_digest TEXT,
                    metric REAL,
                    metadata_json TEXT NOT NULL,
                    created_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS heads (
                    item_key TEXT PRIMARY KEY,
                    blob_digest TEXT NOT NULL,
                    metric REAL NOT NULL,
                    version INTEGER NOT NULL,
                    audit_seq INTEGER NOT NULL,
                    updated_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS wake_queue (
                    item_id TEXT PRIMARY KEY,
                    wake_condition TEXT NOT NULL,
                    max_rot_deadline_utc TEXT NOT NULL,
                    status TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    audit_seq INTEGER NOT NULL,
                    created_utc TEXT NOT NULL,
                    resolved_utc TEXT
                );
                """
            )

    def close(self) -> None:
        """Close the SQLite connection."""
        self._conn.close()

    def __enter__(self) -> "VerifiedLedger":
        """Enter a ledger context.

        Returns:
            This ledger with its database connection open.
        """
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        """Close the ledger and allow any exception to propagate.

        Args:
            exc_type: Exception class, or None on success.
            exc: Exception instance, if any.
            tb: Traceback associated with the exception, if any.
        """
        self.close()

    def _put_blob(self, payload: bytes, now_utc: str) -> str:
        """Store a payload once per digest in the current transaction.

        Args:
            payload: Bytes to retain.
            now_utc: Creation time for a new blob.

        Returns:
            Digest of the stored or previously known payload.

        Raises:
            sqlite3.Error: The database insert fails.
        """
        digest = _sha256(payload)
        self._conn.execute(
            "INSERT OR IGNORE INTO cas_blobs (digest, payload, byte_len, "
            "created_utc) VALUES (?, ?, ?, ?)",
            (digest, sqlite3.Binary(payload), len(payload), now_utc),
        )
        return digest

    def get_blob(self, digest: str) -> bytes:
        """Load a payload and verify its length and hash.

        Args:
            digest: SHA-256 key of the requested payload.

        Returns:
            Verified payload bytes.

        Raises:
            LedgerIntegrityError: The record is missing or its bytes fail
                verification.
        """
        row = self._conn.execute(
            "SELECT payload, byte_len FROM cas_blobs WHERE digest = ?",
            (digest,),
        ).fetchone()
        if row is None:
            raise LedgerIntegrityError(f"Missing CAS blob: {digest}")
        payload = bytes(row[0])
        if len(payload) != int(row[1]) or _sha256(payload) != digest:
            raise LedgerIntegrityError(f"Tampered CAS blob: {digest}")
        return payload

    def _append_audit(
        self,
        *,
        kind: str,
        item_key: str,
        blob_digest: str | None,
        metric: float | None,
        metadata: dict[str, Any],
        now_utc: str,
    ) -> tuple[int, str, str]:
        """Link a new event to the current audit chain tip.

        Args:
            kind: Event type.
            item_key: Artifact or queue identifier.
            blob_digest: Referenced payload digest, if any.
            metric: Proposal score, if any.
            metadata: JSON fields describing the event.
            now_utc: Time of the event in UTC.

        Returns:
            Entry sequence number, previous hash and new hash.

        Raises:
            ValueError: The entry contains cyclic or non-finite data.
            sqlite3.Error: The chain cannot be read or extended.
        """
        last = self._conn.execute(
            "SELECT seq, entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = GENESIS_HASH if last is None else str(last[1])
        next_seq = 1 if last is None else int(last[0]) + 1
        meta_str = _canon(metadata).decode("utf-8")
        entry_payload = {
            "seq": next_seq,
            "prev_hash": prev_hash,
            "kind": kind,
            "item_key": item_key,
            "blob_digest": blob_digest,
            "metric": metric,
            "metadata_json": meta_str,
            "created_utc": now_utc,
        }
        entry_hash = _sha256(_canon(entry_payload))
        self._conn.execute(
            """
            INSERT INTO audit_chain
                (seq, prev_hash, entry_hash, kind, item_key,
                 blob_digest, metric, metadata_json, created_utc)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                prev_hash,
                entry_hash,
                kind,
                item_key,
                blob_digest,
                metric,
                meta_str,
                now_utc,
            ),
        )
        return next_seq, prev_hash, entry_hash

    def get_head(self, item_key: str) -> dict[str, Any] | None:
        """Read the currently accepted version of an item.

        Args:
            item_key: Artifact identifier.

        Returns:
            Digest, score, version and audit details, or None if no proposal
            has been accepted.
        """
        row = self._conn.execute(
            "SELECT blob_digest, metric, version, audit_seq, updated_utc "
            "FROM heads WHERE item_key = ?",
            (item_key,),
        ).fetchone()
        if row is None:
            return None
        return {
            "item_key": item_key,
            "blob_digest": str(row[0]),
            "metric": float(row[1]),
            "version": int(row[2]),
            "audit_seq": int(row[3]),
            "updated_utc": str(row[4]),
        }

    def commit_or_keep(
        self,
        *,
        item_key: str,
        payload: bytes,
        metric: float,
        invariants_ok: bool,
        strict_improve: bool = False,
        metadata: dict[str, Any] | None = None,
        now_utc: str | None = None,
    ) -> dict[str, Any]:
        """Record a proposal and advance the head only if it qualifies.

        Args:
            item_key: Artifact identifier.
            payload: Candidate bytes, retained even on rejection.
            metric: Candidate score, with higher values preferred.
            invariants_ok: Whether the candidate passed all required checks.
            strict_improve: Require a higher score instead of accepting
                ties.
            metadata: Optional JSON fields for the audit record.
            now_utc: UTC timestamp, defaulting to the current time.

        Returns:
            Decision, reason, proposal digest, active head and audit
            reference.

        Raises:
            ValueError: The score or metadata cannot be encoded as finite
                JSON.
            sqlite3.Error: The proposal transaction fails.
        """
        ts = now_utc or _utc_now()
        meta = dict(metadata or {})
        with self._conn:
            digest = self._put_blob(payload, ts)
            cur = self.get_head(item_key)
            if not invariants_ok:
                seq, _, ehash = self._append_audit(
                    kind="REJECT_INVARIANT_FAIL",
                    item_key=item_key,
                    blob_digest=digest,
                    metric=float(metric),
                    metadata=meta,
                    now_utc=ts,
                )
                return {
                    "schema": SCHEMA,
                    "decision": "KEEP_PREVIOUS",
                    "committed": False,
                    "reason": "HARD_INVARIANT_FAILED",
                    "proposal_digest": digest,
                    "active_head": cur,
                    "audit_seq": seq,
                    "entry_hash": ehash,
                }

            if cur is not None:
                improved = (
                    (metric > cur["metric"])
                    if strict_improve
                    else (metric >= cur["metric"])
                )
                if not improved:
                    seq, _, ehash = self._append_audit(
                        kind="REJECT_NON_MONOTONIC",
                        item_key=item_key,
                        blob_digest=digest,
                        metric=float(metric),
                        metadata={**meta, "prev_metric": cur["metric"]},
                        now_utc=ts,
                    )
                    return {
                        "schema": SCHEMA,
                        "decision": "KEEP_PREVIOUS",
                        "committed": False,
                        "reason": "METRIC_REGRESSION",
                        "proposal_digest": digest,
                        "active_head": cur,
                        "audit_seq": seq,
                        "entry_hash": ehash,
                    }

            new_ver = 1 if cur is None else cur["version"] + 1
            seq, _, ehash = self._append_audit(
                kind="COMMIT",
                item_key=item_key,
                blob_digest=digest,
                metric=float(metric),
                metadata={**meta, "version": new_ver},
                now_utc=ts,
            )
            self._conn.execute(
                """
                INSERT INTO heads (
                    item_key, blob_digest, metric, version,
                    audit_seq, updated_utc
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(item_key) DO UPDATE SET
                    blob_digest = excluded.blob_digest,
                    metric = excluded.metric,
                    version = excluded.version,
                    audit_seq = excluded.audit_seq,
                    updated_utc = excluded.updated_utc
                """,
                (item_key, digest, float(metric), new_ver, seq, ts),
            )
            head = self.get_head(item_key)
            return {
                "schema": SCHEMA,
                "decision": "COMMITTED",
                "committed": True,
                "reason": "MONOTONIC_ADVANCE",
                "proposal_digest": digest,
                "active_head": head,
                "audit_seq": seq,
                "entry_hash": ehash,
            }

    def enqueue_hold_trigger(
        self,
        *,
        item_id: str,
        wake_condition: str,
        max_rot_deadline_utc: str,
        metadata: dict[str, Any] | None = None,
        now_utc: str | None = None,
    ) -> dict[str, Any]:
        """Add or replace a pending item and log the transition.

        Args:
            item_id: Queue identifier.
            wake_condition: Nonempty trigger name to match when polling.
            max_rot_deadline_utc: UTC deadline in the same sortable format
                as the polling time.
            metadata: Optional JSON fields to store with the item.
            now_utc: UTC timestamp, defaulting to the current time.

        Returns:
            Holding status, trigger, deadline and audit reference.

        Raises:
            ValueError: The trigger is blank or metadata contains invalid
                values.
            sqlite3.Error: The queue transaction fails.
        """
        cond = wake_condition.strip()
        if not cond:
            raise ValueError(
                "HOLD_UNTIL requires an explicit non-empty wake_condition "
                "(blocks untriggered rot)"
            )
        ts = now_utc or _utc_now()
        meta = dict(metadata or {})
        with self._conn:
            seq, prev_h, ehash = self._append_audit(
                kind="HOLD_UNTIL_ENQUEUE",
                item_key=item_id,
                blob_digest=None,
                metric=None,
                metadata={
                    "wake_condition": cond,
                    "max_rot_deadline_utc": max_rot_deadline_utc,
                    **meta,
                },
                now_utc=ts,
            )
            self._conn.execute(
                """
                INSERT OR REPLACE INTO wake_queue
                    (item_id, wake_condition, max_rot_deadline_utc,
                     status, metadata_json, prev_hash, entry_hash,
                     audit_seq, created_utc, resolved_utc)
                VALUES (?, ?, ?, 'HOLDING', ?, ?, ?, ?, ?, NULL)
                """,
                (
                    item_id,
                    cond,
                    max_rot_deadline_utc,
                    _canon(meta).decode("utf-8"),
                    prev_h,
                    ehash,
                    seq,
                    ts,
                ),
            )
        return {
            "schema": SCHEMA,
            "item_id": item_id,
            "status": "HOLDING",
            "wake_condition": cond,
            "max_rot_deadline_utc": max_rot_deadline_utc,
            "audit_seq": seq,
            "prev_hash": prev_h,
            "entry_hash": ehash,
        }

    def poll_wake_queue(
        self,
        *,
        fired_triggers: set[str] | list[str] | None = None,
        now_utc: str | None = None,
    ) -> dict[str, Any]:
        """Group pending items without changing their stored status.

        The comparison uses timestamp strings. Use the same UTC
        representation for each deadline and the polling time.

        Args:
            fired_triggers: Trigger names that have fired.
            now_utc: UTC timestamp, defaulting to the current time.

        Returns:
            Items grouped by fired trigger, expired deadline or continued
            hold. Trigger matches take precedence over deadline comparisons.

        Raises:
            json.JSONDecodeError: Stored metadata is invalid JSON.
        """
        now_str = now_utc or _utc_now()
        fired = set(fired_triggers or ())
        rows = self._conn.execute(
            "SELECT item_id, wake_condition, max_rot_deadline_utc, "
            "metadata_json "
            "FROM wake_queue WHERE status = 'HOLDING' ORDER BY item_id"
        ).fetchall()
        due_trigger: list[dict[str, Any]] = []
        rot_expired: list[dict[str, Any]] = []
        still_holding: list[dict[str, Any]] = []
        for item_id, cond, deadline, meta_json in rows:
            rec = {
                "item_id": str(item_id),
                "wake_condition": str(cond),
                "max_rot_deadline_utc": str(deadline),
                "metadata": json.loads(meta_json),
            }
            if str(cond) in fired:
                due_trigger.append(rec)
            elif str(now_str) >= str(deadline):
                rot_expired.append(rec)
            else:
                still_holding.append(rec)
        return {
            "schema": SCHEMA,
            "now_utc": now_str,
            "due_by_trigger": due_trigger,
            "rot_deadline_expired": rot_expired,
            "still_holding": still_holding,
        }

    def resolve_wake_item(
        self,
        *,
        item_id: str,
        resolution: str,
        now_utc: str | None = None,
    ) -> dict[str, Any]:
        """Update a queue item's status and append the resolution event.

        Args:
            item_id: Identifier of the existing queue entry.
            resolution: New status to record.
            now_utc: UTC timestamp, defaulting to the current time.

        Returns:
            Resolution and the corresponding audit reference.

        Raises:
            KeyError: The queue has no entry with that identifier.
            sqlite3.Error: The resolution transaction fails.
        """
        ts = now_utc or _utc_now()
        with self._conn:
            existing = self._conn.execute(
                "SELECT wake_condition, max_rot_deadline_utc "
                "FROM wake_queue WHERE item_id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                raise KeyError(f"Unknown wake_queue item_id: {item_id}")
            seq, prev_h, ehash = self._append_audit(
                kind="HOLD_UNTIL_RESOLVED",
                item_key=item_id,
                blob_digest=None,
                metric=None,
                metadata={"resolution": resolution},
                now_utc=ts,
            )
            self._conn.execute(
                """
                UPDATE wake_queue
                SET status = ?, resolved_utc = ?,
                    prev_hash = ?, entry_hash = ?, audit_seq = ?
                WHERE item_id = ?
                """,
                (resolution, ts, prev_h, ehash, seq, item_id),
            )
        return {
            "schema": SCHEMA,
            "item_id": item_id,
            "resolution": resolution,
            "audit_seq": seq,
            "prev_hash": prev_h,
            "entry_hash": ehash,
        }

    def verify_integrity(self) -> dict[str, Any]:
        """Rehash stored bytes and replay the audit chain from genesis.

        Returns:
            Integrity verdict, record counts, chain tip and detected
            mismatches in blobs, audit entries, active heads or queued
            items.

        Raises:
            sqlite3.Error: A ledger table cannot be read.
        """
        errors: list[str] = []

        # 1. Verify every CAS blob byte digest & byte length
        blobs = self._conn.execute(
            "SELECT digest, payload, byte_len FROM cas_blobs"
        ).fetchall()
        valid_digests: set[str] = set()
        for digest, payload, byte_len in blobs:
            raw = bytes(payload)
            if len(raw) != int(byte_len) or _sha256(raw) != str(digest):
                errors.append(f"CAS_BLOB_CORRUPT:{digest}")
            else:
                valid_digests.add(str(digest))

        # Replay the chain from genesis to reconstruct heads and wake events.
        chain_rows = self._conn.execute(
            "SELECT seq, prev_hash, entry_hash, kind, item_key, "
            "blob_digest, metric, metadata_json, created_utc "
            "FROM audit_chain ORDER BY seq ASC"
        ).fetchall()
        expected_prev = GENESIS_HASH
        expected_seq = 1
        expected_heads: dict[str, tuple[str, float, int, int]] = {}
        expected_wake: dict[str, dict[str, Any]] = {}

        for (
            seq,
            prev_h,
            entry_h,
            kind,
            key,
            bdig,
            metric,
            meta_s,
            created,
        ) in chain_rows:
            if int(seq) != expected_seq:
                errors.append(
                    f"AUDIT_SEQ_GAP:expected={expected_seq}:got={seq}"
                )
            if str(prev_h) != expected_prev:
                errors.append(f"AUDIT_PREV_HASH_MISMATCH:seq={seq}")
            recomp = _sha256(
                _canon(
                    {
                        "seq": int(seq),
                        "prev_hash": str(prev_h),
                        "kind": str(kind),
                        "item_key": str(key),
                        "blob_digest": bdig,
                        "metric": metric,
                        "metadata_json": str(meta_s),
                        "created_utc": str(created),
                    }
                )
            )
            if recomp != str(entry_h):
                errors.append(f"AUDIT_ENTRY_HASH_TAMPERED:seq={seq}")
            if bdig is not None and str(bdig) not in valid_digests:
                errors.append(
                    f"AUDIT_MISSING_OR_BAD_BLOB:seq={seq}:digest={bdig}"
                )

            meta_obj = json.loads(str(meta_s))
            if str(kind) == "COMMIT":
                expected_heads[str(key)] = (
                    str(bdig),
                    float(metric),
                    int(meta_obj["version"]),
                    int(seq),
                )
            elif str(kind) == "HOLD_UNTIL_ENQUEUE":
                expected_wake[str(key)] = {
                    "wake_condition": str(meta_obj["wake_condition"]),
                    "max_rot_deadline_utc": str(
                        meta_obj["max_rot_deadline_utc"]
                    ),
                    "status": "HOLDING",
                    "prev_hash": str(prev_h),
                    "entry_hash": str(entry_h),
                    "audit_seq": int(seq),
                }
            elif (
                str(kind) == "HOLD_UNTIL_RESOLVED"
                and str(key) in expected_wake
            ):
                expected_wake[str(key)]["status"] = str(meta_obj["resolution"])
                expected_wake[str(key)]["prev_hash"] = str(prev_h)
                expected_wake[str(key)]["entry_hash"] = str(entry_h)
                expected_wake[str(key)]["audit_seq"] = int(seq)

            expected_prev = str(entry_h)
            expected_seq = int(seq) + 1

        # Detect head swaps by comparing with the last commit for each key.
        heads_rows = self._conn.execute(
            "SELECT item_key, blob_digest, metric, version, audit_seq "
            "FROM heads"
        ).fetchall()
        actual_heads = {
            str(k): (str(d), float(m), int(v), int(s))
            for k, d, m, v, s in heads_rows
        }
        for key in sorted(
            set(expected_heads.keys()) | set(actual_heads.keys())
        ):
            act = actual_heads.get(key)
            exp = expected_heads.get(key)
            if act is None or exp is None or act != exp:
                errors.append(f"HEAD_AUDIT_MISMATCH:{key}")
            elif act[0] not in valid_digests:
                errors.append(f"HEAD_DANGLING_OR_BAD_BLOB:{key}")

        # Compare the queue with its recorded transitions.
        wake_rows = self._conn.execute(
            "SELECT item_id, wake_condition, max_rot_deadline_utc, "
            "status, prev_hash, entry_hash, audit_seq "
            "FROM wake_queue"
        ).fetchall()
        actual_wake = {
            str(iid): {
                "wake_condition": str(cond),
                "max_rot_deadline_utc": str(ddl),
                "status": str(st),
                "prev_hash": str(ph),
                "entry_hash": str(eh),
                "audit_seq": int(aseq),
            }
            for iid, cond, ddl, st, ph, eh, aseq in wake_rows
        }
        for item_id in sorted(
            set(expected_wake.keys()) | set(actual_wake.keys())
        ):
            if actual_wake.get(item_id) != expected_wake.get(item_id):
                errors.append(f"WAKE_QUEUE_AUDIT_MISMATCH:{item_id}")

        passed = len(errors) == 0
        return {
            "schema": SCHEMA,
            "status": "INTEGRITY_OK"
            if passed
            else "FAIL_CLOSED_INTEGRITY_ERROR",
            "passed": passed,
            "n_blobs": len(blobs),
            "n_audit_entries": len(chain_rows),
            "n_heads": len(heads_rows),
            "n_wake_items": len(wake_rows),
            "chain_tip": expected_prev,
            "errors": errors,
        }
