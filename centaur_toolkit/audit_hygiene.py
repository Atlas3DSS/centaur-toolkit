#!/usr/bin/env python3
"""Check coverage, workspace files, PNG metadata and Markdown.

Coverage checks tokenize Python comments and compare executed lines to
statements in the syntax tree. Leak checks use configured regular
expressions on text and supported PNG metadata.
"""

from __future__ import annotations

import ast
import io
import os
import re
import runpy
import struct
import sys
import tokenize
import trace
import zlib
from pathlib import Path
from typing import Any, Sequence

SCHEMA = "centaur-audit-hygiene-v2"
PRAGMA_TOKEN = "pragma:" + " no cover"

# Split sensitive patterns so the scanner can check its own source.
_LEAK_RULES: list[tuple[str, str]] = [
    (
        "unix_home_path",
        r"(?:"
        + r"/ho"
        + r"me/"
        + r"|"
        + r"/m"
        + r"nt/"
        + r"|"
        + r"/Us"
        + r"ers/"
        + r")[A-Za-z0-9._/-]+",
    ),
    ("win_user_path", r"[A-Za-z]:\\" + r"Users\\" + r"[A-Za-z0-9._\\-]+"),
    ("tailscale_domain", r"\b[a-zA-Z0-9-]+\.ts\.net\b"),
    (
        "cgnat_tailscale_ip",
        r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b",
    ),
    (
        "rfc1918_private_ip",
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        r"|192\.168\.\d{1,3}\.\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
    ),
    ("internal_ticket_id", r"#(?:1[0-9]{3}|2[0-9]{3})\b"),
    ("receipt_handle", r"\batt-[0-9a-f]{8}\b"),
    ("internal_sb_cmd", r"\bsb\s+(?:send|run|work|attest|jobs|agents)\b"),
]

_SLOP_RULES: list[tuple[str, str]] = [
    ("exclamation_prose", r"[A-Za-z0-9\)]!(?:\s|$)"),
    ("ai_antithesis", r"This isn't [^.]{1,50}\s+[—–-]\s+it's "),
    (
        "rhetorical_filler",
        r"(?:Sounds obvious, right\?|And here's the kicker:"
        r"|Here's why that matters:)",
    ),
    ("hype_adjective", r"\b(?:rock-solid|game-changing|bulldoze|trivially)\b"),
    (
        "promo_header",
        r"Why Choose|Explain Like I'm 5|Cool Things to Explore|Extra Goodies",
    ),
]

# T1 precompiled DFA pattern tables (compiled once at module load).
_COMPILED_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pat, flags=re.IGNORECASE)) for name, pat in _LEAK_RULES
)
_COMPILED_SLOP_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pat, flags=re.IGNORECASE)) for name, pat in _SLOP_RULES
)
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
_BACKTICK_RE = re.compile(r"`[^`]+`")


def scan_pragma_exclusions(py_files: Sequence[Path]) -> dict[str, Any]:
    """Find coverage exclusions in Python comment tokens.

    Args:
        py_files: UTF-8 Python sources to tokenize.

    Returns:
        File count, matching comments with line numbers and a pass flag.

    Raises:
        OSError: A source cannot be read.
        tokenize.TokenError: Tokenization fails on incomplete input.
    """
    findings: list[dict[str, Any]] = []
    for path in py_files:
        src = path.read_text(encoding="utf-8")
        tokens = tokenize.generate_tokens(io.StringIO(src).readline)
        for tok in tokens:
            if (
                tok.type == tokenize.COMMENT
                and PRAGMA_TOKEN in tok.string.lower()
            ):
                findings.append(
                    {
                        "file": path.name,
                        "line": tok.start[0],
                        "comment": tok.string.strip(),
                    }
                )
    passed = len(findings) == 0
    return {
        "schema": SCHEMA,
        "check": "TOKENIZE_PRAGMA_SCAN",
        "files_scanned": len(py_files),
        "n_findings": len(findings),
        "passed": passed,
        "status": "ZERO_PRAGMA_OK" if passed else "PRAGMA_EXCLUSIONS_FOUND",
        "findings": findings,
    }


def _ast_executable_lines(path: Path) -> set[int]:
    """Collect statement lines for the coverage denominator.

    Args:
        path: Python source file to parse.

    Returns:
        One-based starting lines excluding standalone strings and blocks
        guarded by comparisons with __name__ on the left.

    Raises:
        SyntaxError: The source cannot be parsed.
        OSError: The source cannot be read.
    """
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(path))
    excluded: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            if (
                isinstance(node.test.left, ast.Name)
                and node.test.left.id == "__name__"
                and node.lineno
                and node.end_lineno
            ):
                excluded.update(range(node.lineno, node.end_lineno + 1))

    exec_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            if (
                isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                continue
            if getattr(node, "lineno", None):
                exec_lines.add(node.lineno)
    return exec_lines - excluded


def _exec_under_trace(
    test_path: Path,
) -> tuple[int, dict[tuple[str, int], int]]:
    """Trace a test script and restore the caller's arguments and hook.

    Args:
        test_path: Script to run as the main module.

    Returns:
        Exit code and hit counts keyed by filename and line number.

    Raises:
        OSError: The script cannot be read.
    """
    prev_trace = sys.gettrace()
    tracer = trace.Trace(count=True, trace=False)
    old_argv = sys.argv[:]
    sys.argv = [str(test_path)]
    exit_code = 0
    try:
        tracer.runfunc(runpy.run_path, str(test_path), run_name="__main__")
    except SystemExit as exc:
        exit_code = (
            int(exc.code)
            if isinstance(exc.code, int)
            else (0 if exc.code is None else 1)
        )
    finally:
        sys.argv = old_argv
        sys.settrace(prev_trace)
    return exit_code, dict(tracer.results().counts)


def run_strict_coverage(
    *,
    test_script: Path,
    target_files: Sequence[Path],
    threshold: float = 90.0,
) -> dict[str, Any]:
    """Check each target against a coverage threshold without pragmas.

    Args:
        test_script: Test script to execute under the standard library
            tracer.
        target_files: Python sources to scan and measure.
        threshold: Minimum percentage of statement lines hit in each file.

    Returns:
        Status, pragma findings and available coverage figures by file.
        Exclusions and test failures stop measurement early.

    Raises:
        OSError: A required file cannot be read.
        SyntaxError: Source code cannot be parsed.
    """
    targets = [p.resolve() for p in target_files]
    pragma_rep = scan_pragma_exclusions(targets)
    if not pragma_rep["passed"]:
        return {
            "schema": SCHEMA,
            "status": "FAIL_PRAGMA_EXCLUSIONS",
            "passed": False,
            "threshold": threshold,
            "pragma_scan": pragma_rep,
            "targets": [],
        }

    test_path = test_script.resolve()
    test_dir = str(test_path.parent)
    added_sys = False
    if test_dir not in sys.path:
        sys.path.insert(0, test_dir)
        added_sys = True

    try:
        exit_code, raw_counts = _exec_under_trace(test_path)
    finally:
        if added_sys and test_dir in sys.path:
            sys.path.remove(test_dir)

    if exit_code != 0:
        return {
            "schema": SCHEMA,
            "status": "FAIL_TESTS_NONZERO",
            "passed": False,
            "test_exit_code": exit_code,
            "threshold": threshold,
            "pragma_scan": pragma_rep,
            "targets": [],
        }

    hit_by_file: dict[str, set[int]] = {}
    for (fname, lineno), count in raw_counts.items():
        if count > 0:
            hit_by_file.setdefault(os.path.realpath(fname), set()).add(lineno)

    rows: list[dict[str, Any]] = []
    all_ok = True
    tot_hits = 0
    tot_active = 0
    for tp in targets:
        active = _ast_executable_lines(tp)
        hits = hit_by_file.get(os.path.realpath(str(tp)), set()) & active
        pct = (100.0 * len(hits) / len(active)) if active else 100.0
        ok = pct >= threshold
        if not ok:
            all_ok = False
        tot_hits += len(hits)
        tot_active += len(active)
        rows.append(
            {
                "file": tp.name,
                "hits": len(hits),
                "total": len(active),
                "coverage_pct": round(pct, 2),
                "ok": ok,
                "missed_sample": sorted(active - hits)[:10],
            }
        )

    combined = (100.0 * tot_hits / tot_active) if tot_active else 100.0
    return {
        "schema": SCHEMA,
        "status": "COVERAGE_OK" if all_ok else "COVERAGE_BELOW_THRESHOLD",
        "passed": all_ok,
        "threshold": threshold,
        "combined_coverage_pct": round(combined, 2),
        "pragma_scan": pragma_rep,
        "targets": rows,
    }


def scan_leaks_text(
    text: str,
    *,
    source_name: str = "<text>",
    extra_patterns: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Find configured patterns in text, ignoring case.

    Args:
        text: Content to scan one line at a time.
        source_name: Source label to attach to each match.
        extra_patterns: Additional regular expressions to check.

    Returns:
        First match per rule and line, with source and rule name.

    Raises:
        re.error: A supplied regular expression is invalid.
    """
    rules: tuple[tuple[str, re.Pattern[str]], ...] = _COMPILED_LEAK_RULES
    if extra_patterns:
        rules = rules + tuple(
            (f"custom_{i}", re.compile(pat, flags=re.IGNORECASE))
            for i, pat in enumerate(extra_patterns)
        )
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_name, compiled in rules:
            m = compiled.search(line)
            if m:
                hits.append(
                    {
                        "source": source_name,
                        "line": lineno,
                        "rule": rule_name,
                        "match": m.group(0),
                    }
                )
    return hits


def _decode_png_itxt(data: bytes) -> str:
    """Decode the text in a PNG iTXt payload.

    Args:
        data: Chunk bytes without length, type or checksum.

    Returns:
        Keyword and text, falling back to decoded bytes for incomplete
        fields.

    Raises:
        zlib.error: A compressed body cannot be decompressed.
    """
    nul1 = data.find(b"\x00")
    if nul1 != -1 and nul1 + 3 <= len(data):
        kw = data[:nul1].decode("latin-1", errors="replace")
        comp_flag = data[nul1 + 1]
        rest = data[nul1 + 3 :]
        nul2 = rest.find(b"\x00")
        if nul2 != -1:
            rest2 = rest[nul2 + 1 :]
            nul3 = rest2.find(b"\x00")
            if nul3 != -1:
                raw_text = rest2[nul3 + 1 :]
                body = (
                    zlib.decompress(raw_text).decode("utf-8", errors="replace")
                    if comp_flag == 1
                    else raw_text.decode("utf-8", errors="replace")
                )
                return f"{kw}: {body}"
    return data.decode("utf-8", errors="replace")


def scan_png_metadata_leaks(
    png_path: Path, *, extra_patterns: Sequence[str] = ()
) -> list[dict[str, Any]]:
    """Scan PNG tEXt, zTXt and iTXt chunks for leaks.

    Args:
        png_path: Image file to inspect.
        extra_patterns: Additional regular expressions to match.

    Returns:
        Leak findings from text metadata, including compressed chunks.

    Raises:
        ValueError: The file lacks the PNG signature.
        OSError: The image cannot be read.
    """
    raw = png_path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Not a valid PNG signature: {png_path}")

    hits: list[dict[str, Any]] = []
    pos = 8
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        text_payload: str | None = None
        if ctype == b"tEXt":
            text_payload = data.decode("latin-1", errors="replace")
        elif ctype == b"zTXt":
            nul = data.find(b"\x00")
            if nul != -1 and nul + 2 <= len(data):
                key = data[:nul].decode("latin-1", errors="replace")
                body = zlib.decompress(data[nul + 2 :]).decode(
                    "utf-8", errors="replace"
                )
                text_payload = f"{key}: {body}"
        elif ctype == b"iTXt":
            text_payload = _decode_png_itxt(data)
        if text_payload is not None:
            hits.extend(
                scan_leaks_text(
                    text_payload,
                    source_name=f"{png_path.name}:{ctype.decode('ascii')}",
                    extra_patterns=extra_patterns,
                )
            )
        if ctype == b"IEND":
            break
    return hits


def lint_markdown_prose(
    md_path: Path, *, extra_leak_patterns: Sequence[str] = ()
) -> dict[str, Any]:
    """Check Markdown prose for filler, dense metrics and leaks.

    Args:
        md_path: UTF-8 Markdown file to scan outside fenced code blocks.
        extra_leak_patterns: Additional regular expressions for sensitive
            content.

    Returns:
        Pass flag and list of issues with file, line, rule and match.

    Raises:
        OSError: The Markdown file cannot be read.
        re.error: A supplied regular expression is invalid.
    """
    text = md_path.read_text(encoding="utf-8")
    issues: list[dict[str, Any]] = []
    in_code = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        check_excl = _MD_IMAGE_RE.sub("", line)
        for rule_name, compiled in _COMPILED_SLOP_RULES:
            target = check_excl if rule_name == "exclamation_prose" else line
            m = compiled.search(target)
            if m:
                issues.append(
                    {
                        "file": md_path.name,
                        "line": lineno,
                        "rule": rule_name,
                        "match": m.group(0),
                    }
                )
        if not stripped.startswith("|") and not stripped.startswith("#"):
            words = len(stripped.split())
            ticks = len(_BACKTICK_RE.findall(stripped))
            if words > 140 and ticks >= 12:
                issues.append(
                    {
                        "file": md_path.name,
                        "line": lineno,
                        "rule": "telemetry_wall",
                        "match": f"{words} words / {ticks} spans",
                    }
                )
        for leak in scan_leaks_text(
            line, source_name=md_path.name, extra_patterns=extra_leak_patterns
        ):
            issues.append(
                {
                    "file": md_path.name,
                    "line": lineno,
                    "rule": leak["rule"],
                    "match": leak["match"],
                }
            )

    passed = len(issues) == 0
    return {
        "schema": SCHEMA,
        "file": md_path.name,
        "passed": passed,
        "status": "DESLOP_PASS" if passed else "DESLOP_FAIL",
        "n_issues": len(issues),
        "issues": issues,
    }


def scan_workspace_hygiene(
    root_dir: Path,
    *,
    extra_leak_patterns: Sequence[str] = (),
    exclude_filenames: Sequence[str] = (),
) -> dict[str, Any]:
    """Inspect workspace files for clutter, leaks and exclusions.

    Args:
        root_dir: Directory to scan recursively, skipping Git metadata.
        extra_leak_patterns: Additional patterns for text files and PNG
            metadata.
        exclude_filenames: Basenames to skip when scanning contents.

    Returns:
        Combined verdict, clutter paths, leak findings and pragma report.

    Raises:
        OSError: A selected file cannot be read.
        ValueError: A PNG signature is invalid.
    """
    root = root_dir.resolve()
    excluded = set(exclude_filenames)
    clutter: list[str] = []
    leak_hits: list[dict[str, Any]] = []
    py_files: list[Path] = []
    text_exts = {
        ".md",
        ".txt",
        ".json",
        ".jsonl",
        ".py",
        ".sh",
        ".csv",
        ".yaml",
        ".yml",
        ".toml",
        ".log",
    }

    for p in sorted(root.rglob("*")):
        rel_parts = p.relative_to(root).parts
        if ".git" in rel_parts:
            continue
        rel = p.relative_to(root).as_posix()
        if p.name in ("__pycache__", ".lake") or p.suffix in (
            ".pyc",
            ".olean",
        ):
            clutter.append(rel)
            continue
        if not p.is_file() or p.name in excluded:
            continue
        if p.suffix == ".py":
            py_files.append(p)
        if p.suffix.lower() == ".png":
            leak_hits.extend(
                scan_png_metadata_leaks(p, extra_patterns=extra_leak_patterns)
            )
        elif p.suffix.lower() in text_exts:
            content = p.read_text(encoding="utf-8", errors="replace")
            leak_hits.extend(
                scan_leaks_text(
                    content,
                    source_name=rel,
                    extra_patterns=extra_leak_patterns,
                )
            )

    pragma_rep = scan_pragma_exclusions(py_files)
    passed = (
        (len(clutter) == 0) and (len(leak_hits) == 0) and pragma_rep["passed"]
    )
    return {
        "schema": SCHEMA,
        "status": "HYGIENE_OK" if passed else "HYGIENE_VIOLATION",
        "passed": passed,
        "n_clutter": len(clutter),
        "clutter": clutter,
        "n_leaks": len(leak_hits),
        "leaks": leak_hits,
        "pragma_scan": pragma_rep,
    }
