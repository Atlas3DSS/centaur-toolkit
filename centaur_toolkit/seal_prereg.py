#!/usr/bin/env python3
"""Seal experimental protocols and code before execution.

The seal records paths, sizes, SHA-256 digests and a UTC lock time.
Verification checks the manifest, the files and the timing of any supplied
results.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

SCHEMA = "centaur-seal-v1"


def utc_now_iso() -> str:
    """Read the current UTC time.

    Returns:
        ISO 8601 timestamp with whole seconds and a trailing Z.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(ts: str) -> datetime:
    """Normalize an ISO 8601 timestamp to UTC.

    Args:
        ts: Timestamp with Z, an offset or an implicit UTC time zone.

    Returns:
        Time zone aware datetime in UTC.

    Raises:
        ValueError: The timestamp cannot be parsed.
    """
    norm = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def sha256_bytes(data: bytes) -> str:
    """Hash an in-memory byte sequence.

    Args:
        data: Bytes to hash.

    Returns:
        Lowercase hexadecimal SHA-256 digest.
    """
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Hash a file in chunks to limit memory use.

    Args:
        path: File to read in binary mode.

    Returns:
        Lowercase hexadecimal SHA-256 digest.

    Raises:
        OSError: The file cannot be read.
    """
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    """Encode a value as compact JSON with sorted keys.

    Args:
        obj: Value to serialize for a reproducible digest.

    Returns:
        UTF-8 bytes of the serialized value.

    Raises:
        TypeError: An object cannot be encoded as JSON.
        ValueError: The input contains a cycle or non-finite number.
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _rel_posix(root_dir: Path, target: Path) -> str:
    """Resolve a file path relative to the seal root.

    Args:
        root_dir: Base directory for recorded paths.
        target: Path to resolve, including symbolic links.

    Returns:
        Relative path with forward slashes.

    Raises:
        ValueError: The resolved target is outside the root.
    """
    return target.resolve().relative_to(root_dir.resolve()).as_posix()


def seal_protocol_and_code(
    *,
    root_dir: Path,
    protocol_file: Path,
    code_files: Sequence[Path],
    seal_json_path: Path,
    protocol_sha_path: Path | None = None,
    code_sha_path: Path | None = None,
    utc_timestamp: str | None = None,
) -> dict[str, Any]:
    """Record protocol and code digests in a timestamped manifest.

    Args:
        root_dir: Base directory for the recorded paths.
        protocol_file: Protocol document to lock.
        code_files: Source files to lock, deduplicated by resolved relative
            path.
        seal_json_path: Destination for the JSON manifest.
        protocol_sha_path: Optional checksum file for the protocol.
        code_sha_path: Optional checksum file for the code.
        utc_timestamp: Lock time in ISO 8601 format, defaulting to the
            current UTC time.

    Returns:
        Written manifest including its own payload digest.

    Raises:
        FileNotFoundError: A protocol or source file is missing.
        ValueError: A path lies outside the root or the timestamp is
            invalid.
        OSError: An input cannot be read or an output cannot be written.
    """
    root = root_dir.resolve()
    proto = protocol_file.resolve()
    if not proto.is_file():
        raise FileNotFoundError(f"Protocol file not found: {proto}")

    proto_rel = _rel_posix(root, proto)
    proto_hash = sha256_file(proto)

    locked_code: list[dict[str, Any]] = []
    seen_rels: set[str] = set()
    for cf in code_files:
        cp = cf.resolve()
        if not cp.is_file():
            raise FileNotFoundError(f"Code file not found: {cp}")
        rel = _rel_posix(root, cp)
        if rel in seen_rels:
            continue
        seen_rels.add(rel)
        locked_code.append(
            {
                "path": rel,
                "sha256": sha256_file(cp),
                "bytes": cp.stat().st_size,
            }
        )
    locked_code.sort(key=lambda row: row["path"])

    lock_utc = utc_timestamp or utc_now_iso()
    parse_utc_iso(lock_utc)

    core_payload = {
        "schema": SCHEMA,
        "lock_utc": lock_utc,
        "protocol": {
            "path": proto_rel,
            "sha256": proto_hash,
            "bytes": proto.stat().st_size,
        },
        "code_files": locked_code,
    }
    seal_doc = {
        **core_payload,
        "manifest_sha256": sha256_bytes(canonical_json_bytes(core_payload)),
    }

    seal_json_path.parent.mkdir(parents=True, exist_ok=True)
    seal_json_path.write_text(
        json.dumps(seal_doc, indent=2) + "\n", encoding="utf-8"
    )

    if protocol_sha_path is not None:
        protocol_sha_path.write_text(
            f"{proto_hash}  {proto_rel}\n", encoding="utf-8"
        )
    if code_sha_path is not None:
        lines = [f"{row['sha256']}  {row['path']}" for row in locked_code]
        code_sha_path.write_text(
            "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
        )

    return seal_doc


def verify_seal(
    *,
    root_dir: Path,
    seal_json_path: Path,
    result_files: Sequence[Path] | None = None,
    result_timestamps_utc: dict[str, str] | None = None,
    clock_skew_tolerance_s: float = 0.0,
) -> dict[str, Any]:
    """Check sealed files and the chronology of reported results.

    Args:
        root_dir: Base directory for paths stored in the manifest.
        seal_json_path: JSON seal to verify.
        result_files: Optional files whose modification times are checked.
        result_timestamps_utc: Additional result labels mapped to ISO 8601
            timestamps.
        clock_skew_tolerance_s: Seconds a result may precede the lock time.

    Returns:
        Manifest verdict, per-file checks, timing checks and failure
        reasons.

    Raises:
        OSError: The seal or a present file cannot be read.
        ValueError: The JSON or a timestamp cannot be parsed.
        KeyError: The seal lacks a required field.
    """
    root = root_dir.resolve()
    raw = json.loads(seal_json_path.read_text(encoding="utf-8"))

    reasons: list[str] = []
    expected_manifest = raw.get("manifest_sha256", "")
    core_payload = {k: v for k, v in raw.items() if k != "manifest_sha256"}
    recomputed_manifest = sha256_bytes(canonical_json_bytes(core_payload))
    if expected_manifest != recomputed_manifest:
        reasons.append("MANIFEST_HASH_TAMPERED")

    lock_dt = parse_utc_iso(raw["lock_utc"])

    entries = [raw["protocol"], *raw["code_files"]]
    checked_files: list[dict[str, Any]] = []
    for entry in entries:
        fpath = root / entry["path"]
        if not fpath.is_file():
            reasons.append(f"MISSING_LOCKED_FILE:{entry['path']}")
            checked_files.append(
                {"path": entry["path"], "ok": False, "reason": "MISSING"}
            )
            continue
        actual = sha256_file(fpath)
        ok = actual == entry["sha256"]
        if not ok:
            reasons.append(f"POST_SEAL_MUTATION:{entry['path']}")
        checked_files.append(
            {
                "path": entry["path"],
                "expected_sha256": entry["sha256"],
                "actual_sha256": actual,
                "ok": ok,
            }
        )

    chronology_checks: list[dict[str, Any]] = []
    for rf in result_files or ():
        rp = rf.resolve()
        if not rp.is_file():
            reasons.append(f"MISSING_RESULT_FILE:{rp.name}")
            chronology_checks.append(
                {"path": rp.name, "ok": False, "reason": "MISSING"}
            )
            continue
        mtime_dt = datetime.fromtimestamp(rp.stat().st_mtime, tz=timezone.utc)
        delta_s = (mtime_dt - lock_dt).total_seconds()
        ok = delta_s >= -float(clock_skew_tolerance_s)
        if not ok:
            reasons.append(f"RESULT_PREDATES_SEAL:{rp.name}")
        chronology_checks.append(
            {
                "path": rp.name,
                "result_utc": mtime_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "seconds_after_seal": round(delta_s, 3),
                "ok": ok,
            }
        )

    for label, ts in (result_timestamps_utc or {}).items():
        res_dt = parse_utc_iso(ts)
        delta_s = (res_dt - lock_dt).total_seconds()
        ok = delta_s >= -float(clock_skew_tolerance_s)
        if not ok:
            reasons.append(f"TIMESTAMP_PREDATES_SEAL:{label}")
        chronology_checks.append(
            {
                "path": label,
                "result_utc": res_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "seconds_after_seal": round(delta_s, 3),
                "ok": ok,
            }
        )

    passed = len(reasons) == 0
    return {
        "schema": SCHEMA,
        "status": "SEAL_VERIFIED" if passed else "FAIL_CLOSED_SEAL_VIOLATION",
        "passed": passed,
        "lock_utc": raw["lock_utc"],
        "n_locked_files": len(entries),
        "n_verified_files": sum(1 for row in checked_files if row["ok"]),
        "chronology_checks": chronology_checks,
        "reasons": reasons,
        "files": checked_files,
    }


def build_sha256sums(
    root_dir: Path,
    output_file: Path,
    exclude_names: Sequence[str] = ("SHA256SUMS.txt",),
) -> list[dict[str, str]]:
    """Write a sorted checksum manifest for a directory tree.

    Args:
        root_dir: Directory to walk recursively.
        output_file: Destination for the checksum lines.
        exclude_names: Basenames or relative paths to omit from the
            manifest.

    Returns:
        Relative paths and SHA-256 digests in manifest order.

    Raises:
        OSError: A file cannot be read or the manifest cannot be written.
    """
    root = root_dir.resolve()
    excluded = set(exclude_names)
    rows: list[dict[str, str]] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if p.name in excluded or rel in excluded:
            continue
        rows.append({"path": rel, "sha256": sha256_file(p)})
    lines = [f"{r['sha256']}  {r['path']}" for r in rows]
    output_file.write_text(
        "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
    )
    return rows


def verify_sha256sums(root_dir: Path, sums_file: Path) -> dict[str, Any]:
    """Check the files listed in a SHA-256 manifest.

    Args:
        root_dir: Base directory for listed files.
        sums_file: Manifest of digests and paths to read.

    Returns:
        Number checked, parsing and file failures, and a pass flag that
        requires at least one successful check.

    Raises:
        OSError: The manifest or a present file cannot be read.
    """
    root = root_dir.resolve()
    failures: list[str] = []
    checked = 0
    for raw_line in sums_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            failures.append(f"MALFORMED_LINE:{line}")
            continue
        expected, rel = parts[0], parts[1].strip()
        target = root / rel
        checked += 1
        if not target.is_file():
            failures.append(f"MISSING:{rel}")
            continue
        actual = sha256_file(target)
        if actual != expected:
            failures.append(f"MISMATCH:{rel}")
    return {
        "schema": SCHEMA,
        "status": "CHECKSUMS_OK" if not failures else "CHECKSUMS_FAILED",
        "passed": len(failures) == 0 and checked > 0,
        "checked": checked,
        "failures": failures,
    }
