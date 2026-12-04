#!/usr/bin/env python3
"""Tool 1: Pre-Registration & Execution Seal (pure Python stdlib).

Seals a protocol document and pre-execution source files with SHA-256 digests
and a UTC lock timestamp BEFORE any experiment runs, then verifies post-run
that neither thresholds nor code were silently mutated and that result files
were produced strictly after the seal timestamp.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


SCHEMA = "centaur-seal-v1"


def utc_now_iso() -> str:
    """Return current UTC time in canonical ISO-8601 Z format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(ts: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp ending in Z or an explicit offset."""
    norm = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Stream-hash a file with SHA-256 without loading huge files into RAM."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON object deterministically (sorted keys, compact, no NaN)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _rel_posix(root_dir: Path, target: Path) -> str:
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
    """Create cryptographic pre-execution lock files strictly before execution."""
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
    seal_json_path.write_text(json.dumps(seal_doc, indent=2) + "\n", encoding="utf-8")

    if protocol_sha_path is not None:
        protocol_sha_path.write_text(f"{proto_hash}  {proto_rel}\n", encoding="utf-8")
    if code_sha_path is not None:
        lines = [f"{row['sha256']}  {row['path']}" for row in locked_code]
        code_sha_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    return seal_doc


def verify_seal(
    *,
    root_dir: Path,
    seal_json_path: Path,
    result_files: Sequence[Path] | None = None,
    result_timestamps_utc: dict[str, str] | None = None,
    clock_skew_tolerance_s: float = 0.0,
) -> dict[str, Any]:
    """Verify untouched pre-execution files and monotonic lock -> result chronology."""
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
            checked_files.append({"path": entry["path"], "ok": False, "reason": "MISSING"})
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
            chronology_checks.append({"path": rp.name, "ok": False, "reason": "MISSING"})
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
    """Generate a sorted standard sha256sum manifest for all files under root_dir."""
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
    output_file.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return rows


def verify_sha256sums(root_dir: Path, sums_file: Path) -> dict[str, Any]:
    """Verify every line of a standard sha256sum file."""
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
