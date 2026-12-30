"""Bounded, local reconciliation of indexed acceptance ledgers. No media decoding."""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat

from .ingest import read_text, sha256_text

MAX_LEDGERS = 16
MAX_ENTRIES = 2048
MAX_LEDGER_BYTES = 512 * 1024
MAX_DEPTH = 8


def checked_path(root: Path | None, value: str | Path) -> Path:
    """Reject traversal, links, mount redirects and alternate data streams."""
    if not root or not root.is_absolute():
        raise ValueError("missing canonical root")
    path = Path(value)
    if path.is_absolute():
        path = path.relative_to(root)
    if not path.parts or path.anchor or len(path.parts) > 64:
        raise ValueError("invalid relative path")
    candidate = root
    for part in ("", *path.parts):
        if part in {".", ".."} or ":" in part or part.endswith((" ", ".")) or "\0" in part:
            raise ValueError("unsafe path component")
        candidate = candidate / part
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("linked evidence is not supported")
    if not candidate.resolve().is_relative_to(root.resolve()):
        raise ValueError("out-of-scope evidence")
    return candidate


def _accepted_directory(root: Path, title: str) -> Path:
    parent = Path(title).parent
    if parent.parts and parent.parts[0].casefold() == "content":
        parent = Path("assets", *parent.parts[1:])
    return checked_path(root, parent / "accepted")


def _rows(text: str):
    columns = []
    seen_header = False
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            columns = []
            continue
        cells = [x.strip().strip(chr(96)).strip() for x in
                 re.split(r"(?<!\\)\|", line.strip().strip("|"))]
        keys = [x.casefold() for x in cells]
        if {"asset", "technical check", "acceptance decision"}.issubset(keys):
            aliases = {"asset": "path", "technical check": "tech qa", "acceptance decision": "decision"}
            keys = [aliases.get(key, key) for key in keys]
        if {"path", "decision"}.issubset(keys):
            if len(set(keys)) != len(keys):
                raise ValueError("duplicate columns")
            columns = keys
            seen_header = True
        elif columns and not all(re.fullmatch(r":?-+:?", cell) for cell in cells):
            if len(cells) != len(columns):
                raise ValueError("malformed row")
            yield dict(zip(columns, cells))
    if not seen_header:
        raise ValueError("no acceptance table")


def _inventory(root, folder, budget, depth=0):
    if depth > MAX_DEPTH:
        raise ValueError("directory depth limit")
    checked_path(root, folder)
    with os.scandir(folder) as entries:
        for entry in entries:
            budget[0] -= 1
            if budget[0] < 0:
                raise ValueError("entry limit")
            path = checked_path(root, entry.path)
            if entry.is_dir(follow_symlinks=False):
                yield from _inventory(root, path, budget, depth + 1)
            elif entry.is_file(follow_symlinks=False):
                yield path
            else:
                raise ValueError("unsupported entry")


def _passed(value):
    return bool(re.match(r"^(pass(?:ed)?|accepted|approved)(?:\b|:)", value.strip(), re.I))


def reconcile_ledgers(conn, project_id, root, *, ledger=None):
    """Use indexed relative titles, never arbitrary locations named by ledger text."""
    rows = conn.execute(
        "SELECT title,hash FROM sources WHERE project_id=? AND kind='file' "
        "AND (lower(title)='accepted-assets.md' OR lower(title) LIKE '%/accepted-assets.md') "
        "AND (? IS NULL OR title=?) ORDER BY title LIMIT ?",
        (project_id, ledger, ledger, MAX_LEDGERS + 1),
    ).fetchall()
    conflicts = []
    accepted_paths = set()
    coverage = {"ledgers": 0, "accepted": 0, "files": 0, "complete": True,
                "scope": "indexed_ledgers" if rows or ledger else "registered_items_only"}
    # Do not walk arbitrary repositories. A visible acceptance root or indexed
    # acceptance path with no covering ledger is itself a coverage gap.
    if root and not ledger:
        try:
            covered = {_accepted_directory(root, row["title"]) for row in rows}
            candidates = {root / "accepted", root / "assets" / "accepted"}
            for entry in conn.execute(
                "SELECT DISTINCT substr(title,1,instr(lower(title),'/accepted/')+8) FROM sources "
                "WHERE project_id=? AND kind='file' AND instr(lower(title),'/accepted/')>0 LIMIT ?",
                (project_id, MAX_LEDGERS + 1),
            ):
                candidates.add(checked_path(root, entry[0]))
            if any(checked_path(root, folder).is_dir() for folder in candidates - covered):
                coverage["complete"] = False
                conflicts.append({"type": "missing_acceptance_ledger"})
        except (OSError, RuntimeError, ValueError):
            coverage["complete"] = False
            conflicts.append({"type": "ledger_scope_unavailable"})
    if len(rows) > MAX_LEDGERS or (ledger and not rows):
        coverage["complete"] = False
        conflicts.append({"type": "ledger_scope_unavailable"})
    budget = [MAX_ENTRIES]
    from .observations import MAX_PROOF_BYTES, proof_matches
    proof_budget = [MAX_PROOF_BYTES * 2]
    for row in rows[:MAX_LEDGERS]:
        try:
            sheet = checked_path(root, row["title"])
            text = read_text(sheet, MAX_LEDGER_BYTES, root=root, strict_utf8=True)
            if text is None:
                raise ValueError("ledger unavailable")
            if sha256_text(text) != row["hash"]:
                coverage["complete"] = False
                conflicts.append({"type": "ledger_index_stale"})
            folder = _accepted_directory(root, row["title"])
            expected = set()
            for record in _rows(text):
                budget[0] -= 1
                if budget[0] < 0:
                    raise ValueError("row limit")
                if not _passed(record["decision"]):
                    continue
                path = checked_path(root, record["path"])
                if not path.is_relative_to(folder) or path == folder:
                    raise ValueError("out-of-scope row")
                if path in expected:
                    conflicts.append({"type": "duplicate_ledger_entry", "path": path.relative_to(root).as_posix()})
                expected.add(path)
                if "sha256" in record or "sha-256" in record:
                    digest = record.get("sha256", record.get("sha-256", "")).lower()
                    try:
                        verified = re.fullmatch("[0-9a-f]{64}", digest) and proof_matches(
                            root, {"path": record["path"], "sha256": digest}, proof_budget)
                    except (ValueError, OSError, RuntimeError):
                        verified = False
                    if not verified:
                        conflicts.append({"type": "ledger_content_unverified", "path": path.relative_to(root).as_posix()})
                qa = [value for key, value in record.items()
                      if key == "qa" or key.endswith(" qa") or key in {"narrative / continuity", "text / brand"}]
                if not qa or not all(map(_passed, qa)):
                    conflicts.append({"type": "ledger_qa_unverified", "path": path.relative_to(root).as_posix()})
            actual = set(_inventory(root, folder, budget))
            accepted_paths.update(expected)
            coverage["ledgers"] += 1
            coverage["files"] += len(actual)
            coverage["accepted"] += len(expected)
            for paths, reason in ((actual - expected, "file_without_ledger_entry"),
                                  (expected - actual, "accepted_file_missing")):
                for path in sorted(paths):
                    conflicts.append({"type": reason, "path": path.relative_to(root).as_posix()})
        except (OSError, ValueError, RuntimeError):
            coverage["complete"] = False
            conflicts.append({"type": "ledger_scope_unavailable"})
    return coverage, conflicts, accepted_paths
