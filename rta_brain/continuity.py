"""Append-only operational continuity for project brains."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from .capture_adapters import (
    _capture_ancestor_guard,
    _stable_adapter_parent,
    _validate_ancestor_guard,
    normalize_capture_event,
)
from .db import ensure_project, integrity_diagnostics, latest_checkpoint, now_iso
from .handoff import MAX_WORK_ITEMS, checkpoint_reasons
from . import observations
from .operational_ledger import checked_path, reconcile_ledgers
from .repository import RepositoryInspection
from .temporal import temporal_readiness

MAX_EVENT_BYTES = 256_000
MAX_CODEX_EVENTS_PER_RUN = 5_000
VALID_VERIFICATION = {"unverified", "verified", "failed", "stale"}
SENSITIVE_EVENT_KEYS = {
    "api_key", "apikey", "authorization", "cookie", "password", "passwd", "secret",
    "set_cookie", "token", "access_token", "accesstoken", "refresh_token", "refreshtoken",
    "client_secret", "clientsecret", "x_api_key", "openai_api_key",
}
SECRET_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*"),
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|token)\s*[:=]\s*)[^\s,;]+"),
    re.compile(r"(?i)([#?&](?:token|access[_-]?token|api[_-]?key)=)[^&#\s]+"),
    re.compile(r"(?im)^(\s*(?:cookie|set-cookie|authorization)\s*:\s*).+$"),
)
MAX_EVENT_STRING_CHARS = 16_000
MAX_EVENT_LIST_ITEMS = 100
MAX_CODEX_LINE_BYTES = 1_000_000
MAX_SESSION_META_BYTES = 256_000
MAX_SESSION_ID_CHARS = 512
MAX_CURSOR_CHARS = 1_024
MAX_EVENT_TYPE_CHARS = 128
MAX_EVENT_SOURCE_CHARS = 128
MAX_EVENT_NESTING = 64


def reject_windows_network_path(value: str | os.PathLike[str]) -> None:
    """Reject Windows network/device paths lexically before filesystem access."""
    if os.name != "nt":
        return
    raw = os.fspath(value).strip().replace("/", "\\")
    if raw.startswith("\\\\") or raw.casefold().startswith("\\??\\"):
        raise ValueError("Windows network paths are not permitted for session ingestion")


def json_nesting_exceeds(frame: bytes, maximum: int = MAX_EVENT_NESTING) -> bool:
    depth = 0
    in_string = False
    escaped_position = -1
    # Scan structural bytes in native code; transcript text need not enter Python.
    for match in re.finditer(br'["\\{}\[\]]', frame):
        byte = frame[match.start()]
        if in_string:
            if match.start() == escaped_position:
                continue
            elif byte == 0x5C:
                escaped_position = match.start() + 1
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in {0x5B, 0x7B}:
            depth += 1
            if depth > maximum:
                return True
        elif byte in {0x5D, 0x7D}:
            depth = max(0, depth - 1)
    return False


def _validate_event_nesting(value: Any) -> None:
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > MAX_EVENT_NESTING:
            raise ValueError(f"event payload nesting exceeds {MAX_EVENT_NESTING} levels")
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)


def _bounded_identifier(name: str, value: Any, maximum: int) -> str:
    selected = str(value).strip()
    if not selected:
        raise ValueError(f"{name} is required")
    if len(selected) > maximum:
        raise ValueError(f"{name} must be at most {maximum} characters")
    return selected


def init_continuity_schema(conn) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS session_events (
            id INTEGER PRIMARY KEY,
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            session_id TEXT NOT NULL,
            cursor TEXT NOT NULL,
            event_type TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            source TEXT NOT NULL,
            source_hash TEXT,
            verification_status TEXT NOT NULL DEFAULT 'unverified',
            occurred_at TEXT NOT NULL,
            recorded_at TEXT NOT NULL,
            UNIQUE(project_id, session_id, cursor)
        );
        CREATE TABLE IF NOT EXISTS adapter_cursors (
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            adapter TEXT NOT NULL,
            stream_id TEXT NOT NULL,
            cursor INTEGER NOT NULL,
            source_path TEXT,
            source_hash TEXT,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(project_id, adapter, stream_id)
        );
        CREATE TABLE IF NOT EXISTS work_items (
            id INTEGER PRIMARY KEY,
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            item_type TEXT NOT NULL,
            external_id TEXT NOT NULL,
            local_path TEXT,
            qa_state TEXT NOT NULL DEFAULT 'unknown',
            decision TEXT NOT NULL DEFAULT 'pending',
            attempt_count INTEGER NOT NULL DEFAULT 0,
            fallback TEXT NOT NULL DEFAULT '',
            next_action TEXT NOT NULL DEFAULT '',
            metadata_json TEXT NOT NULL DEFAULT '{}',
            updated_at TEXT NOT NULL,
            UNIQUE(project_id, item_type, external_id)
        );
        CREATE TABLE IF NOT EXISTS continuity_checkpoint_marks (
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            session_id TEXT NOT NULL,
            event_id INTEGER NOT NULL REFERENCES session_events(id) ON DELETE CASCADE,
            checkpoint_id INTEGER NOT NULL REFERENCES checkpoints(id) ON DELETE CASCADE,
            trigger TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(project_id, session_id, event_id)
        );
        CREATE INDEX IF NOT EXISTS idx_session_events_project_id ON session_events(project_id, id);
        CREATE TRIGGER IF NOT EXISTS observation_event_no_update
        BEFORE UPDATE ON session_events WHEN OLD.source='local-observation' OR OLD.event_type='work_item'
        BEGIN SELECT RAISE(ABORT,'immutable operational event'); END;
        CREATE TRIGGER IF NOT EXISTS observation_event_no_delete
        BEFORE DELETE ON session_events WHEN OLD.source='local-observation' OR OLD.event_type='work_item'
        BEGIN SELECT RAISE(ABORT,'immutable operational event'); END;
        CREATE INDEX IF NOT EXISTS idx_work_items_project_state ON work_items(project_id, decision, qa_state);
        """
    )
    conn.commit()


def _json_text(payload: Any) -> str:
    text = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    if len(text.encode("utf-8")) > MAX_EVENT_BYTES:
        raise ValueError("event payload exceeds the 256 KB limit")
    return text


def _redact_event_value(value: Any, key: str | None = None) -> Any:
    normalized_key = re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_") if key else ""
    if normalized_key in SENSITIVE_EVENT_KEYS:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(item_key): _redact_event_value(item_value, str(item_key)) for item_key, item_value in value.items()}
    if isinstance(value, list):
        return [_redact_event_value(item) for item in value]
    if isinstance(value, str):
        redacted = value
        for pattern in SECRET_PATTERNS:
            redacted = pattern.sub(
                (lambda match: f"{match.group(1)}[REDACTED]") if pattern.groups else "[REDACTED]",
                redacted,
            )
        return redacted
    return value


def _bound_event_value(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) <= MAX_EVENT_STRING_CHARS:
            return value
        omitted = len(value) - MAX_EVENT_STRING_CHARS
        return value[:MAX_EVENT_STRING_CHARS] + f"\n[TRUNCATED {omitted} CHARACTERS]"
    if isinstance(value, list):
        bounded = [_bound_event_value(item) for item in value[:MAX_EVENT_LIST_ITEMS]]
        if len(value) > MAX_EVENT_LIST_ITEMS:
            bounded.append(f"[TRUNCATED {len(value) - MAX_EVENT_LIST_ITEMS} ITEMS]")
        return bounded
    if isinstance(value, dict):
        return {str(key): _bound_event_value(item) for key, item in value.items()}
    return value


def append_event(
    conn,
    project: str,
    session_id: str,
    cursor: str,
    event_type: str,
    payload: dict[str, Any],
    *,
    source: str = "operator",
    source_hash: str | None = None,
    verification_status: str = "unverified",
    occurred_at: str | None = None,
    _commit: bool = True,
    _project_id: int | None = None,
) -> dict:
    if _commit:
        init_continuity_schema(conn)
    project_id = int(_project_id) if _project_id is not None else ensure_project(conn, project)
    session_id = _bounded_identifier(
        "session_id", session_id, MAX_SESSION_ID_CHARS
    )
    cursor = _bounded_identifier("cursor", cursor, MAX_CURSOR_CHARS)
    event_type = _bounded_identifier(
        "event_type", event_type, MAX_EVENT_TYPE_CHARS
    ).lower().replace(" ", "_")
    source = _bounded_identifier("source", source, MAX_EVENT_SOURCE_CHARS)
    verification_status = str(verification_status).strip().lower()
    if verification_status not in VALID_VERIFICATION:
        raise ValueError(f"invalid verification status: {verification_status}")
    _validate_event_nesting(payload)
    payload_text = _json_text(_bound_event_value(_redact_event_value(payload)))
    timestamp = occurred_at or now_iso()
    recorded_at = now_iso()
    cursor_row = conn.execute(
        """
        INSERT OR IGNORE INTO session_events(
            project_id, session_id, cursor, event_type, payload_json, source,
            source_hash, verification_status, occurred_at, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            project_id, session_id, cursor, event_type, payload_text, source,
            source_hash, verification_status, timestamp, recorded_at,
        ),
    )
    if _commit:
        conn.commit()
    inserted = cursor_row.rowcount == 1
    row = conn.execute(
        "SELECT id FROM session_events WHERE project_id = ? AND session_id = ? AND cursor = ?",
        (project_id, session_id, cursor),
    ).fetchone()
    return {"status": "ok", "project": project, "event_id": int(row["id"]), "inserted": inserted}


def list_events(conn, project: str, session_id: str | None = None, limit: int = 100) -> dict:
    init_continuity_schema(conn)
    project_id = ensure_project(conn, project)
    limit = max(1, min(500, int(limit)))
    params: list[Any] = [project_id]
    where = "project_id = ? AND payload_json <> 'null'"
    if session_id:
        where += " AND session_id = ?"
        params.append(
            _bounded_identifier("session_id", session_id, MAX_SESSION_ID_CHARS)
        )
    params.append(limit)
    rows = conn.execute(
        f"SELECT * FROM session_events WHERE {where} ORDER BY id DESC LIMIT ?", params
    ).fetchall()
    events = []
    for row in reversed(rows):
        item = dict(row)
        item["payload"] = json.loads(item.pop("payload_json"))
        events.append(item)
    return {"status": "ok", "project": project, "events": events}


def _codex_event(payload: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    kind = str(payload.get("type") or "event")
    body = payload.get("payload") if isinstance(payload.get("payload"), dict) else payload
    normalized = normalize_capture_event(
        "codex-jsonl",
        payload,
        source_cursor="legacy",
        observed_at=str(payload.get("timestamp") or "1970-01-01T00:00:00Z"),
        session_id=str(body.get("id") or "legacy-codex-session"),
    )
    if normalized is None:
        return None
    attributes = dict(normalized.attributes)
    if kind == "session_meta":
        return "session_started", attributes
    if kind == "turn_context":
        return "turn_context", attributes
    if kind == "response_item":
        role = body.get("role")
        item_type = body.get("type")
        if role in {"user", "assistant"}:
            if "text" in attributes and "content" not in attributes:
                attributes["content"] = attributes.pop("text")
            return "message", attributes
        if item_type in {"function_call", "function_call_output", "custom_tool_call", "custom_tool_call_output"}:
            return "tool_event", attributes
    if kind == "event_msg":
        event_kind = attributes.pop("event_kind", normalized.event_name)
        return "agent_event", {"type": event_kind, **attributes}
    return None


def _open_stable_codex_session(
    path: Path,
    expected_sessions_root: Path | None,
):
    reject_windows_network_path(path)
    if expected_sessions_root is None:
        return path.open("rb")
    reject_windows_network_path(expected_sessions_root)
    root = expected_sessions_root.expanduser().resolve()
    guard = _capture_ancestor_guard(path, root)
    with _stable_adapter_parent(path, root, guard):
        _validate_ancestor_guard(path, root, guard)
        handle = path.open("rb")
        try:
            opened = os.fstat(handle.fileno())
            current = path.stat()
            if (
                opened.st_dev != current.st_dev
                or opened.st_ino != current.st_ino
                or opened.st_nlink > 1
            ):
                raise ValueError(
                    "Codex session changed identity while it was being opened"
                )
            _validate_ancestor_guard(path, root, guard)
        except BaseException:
            handle.close()
            raise
    return handle


def ingest_codex_session(
    conn, path: Path, project: str, session_id: str | None = None,
    max_events: int = MAX_CODEX_EVENTS_PER_RUN,
    backlog_tail_bytes: int | None = None,
    expected_project_root: Path | None = None,
    expected_sessions_root: Path | None = None,
    binding_start_offset: int = 0,
) -> dict:
    init_continuity_schema(conn)
    reject_windows_network_path(path)
    candidate = path.expanduser()
    if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_nlink > 1:
        raise ValueError("Codex session must be an existing unlinked JSONL file")
    path = candidate.resolve()
    if not path.is_file() or path.suffix.lower() != ".jsonl":
        raise ValueError("Codex session must be an existing JSONL file")
    session_handle = _open_stable_codex_session(path, expected_sessions_root)
    try:
        max_events = max(1, min(MAX_CODEX_EVENTS_PER_RUN, int(max_events)))
        project_id = ensure_project(conn, project)
        if expected_project_root is None:
            project_row = conn.execute(
                "SELECT root_path FROM projects WHERE id = ?",
                (project_id,),
            ).fetchone()
            if project_row is None or not project_row["root_path"]:
                raise ValueError(
                    "Codex session ingestion requires a canonical project root"
                )
            expected_project_root = Path(str(project_row["root_path"]))
        stream_id = session_id or path.stem
        prior = conn.execute(
            "SELECT cursor FROM adapter_cursors WHERE project_id = ? AND adapter = 'codex-jsonl' AND stream_id = ?",
            (project_id, stream_id),
        ).fetchone()
        start = int(prior["cursor"]) if prior else 0
        file_size = path.stat().st_size
    except BaseException:
        session_handle.close()
        raise
    inserted = 0
    ignored = 0
    processed = 0
    conn.execute("SAVEPOINT codex_jsonl_ingest")
    with session_handle as handle:
        try:
            opened = os.fstat(handle.fileno())
            current = path.stat()
            if opened.st_dev != current.st_dev or opened.st_ino != current.st_ino or opened.st_nlink > 1:
                raise ValueError("Codex session changed identity while it was being opened")
            file_size = opened.st_size
            if start < 0 or start > file_size:
                start = 0
            if expected_sessions_root is not None:
                try:
                    path.relative_to(expected_sessions_root.expanduser().resolve())
                except ValueError as exc:
                    raise ValueError("Codex session is outside the configured session directory") from exc
            bound_to_project = False
            if expected_project_root is not None:
                declared_session = None
                declared_cwd = None
                consumed = 0
                handle.seek(0)
                while consumed < MAX_SESSION_META_BYTES:
                    raw_meta = handle.readline(min(MAX_CODEX_LINE_BYTES + 1, MAX_SESSION_META_BYTES - consumed + 1))
                    if not raw_meta or len(raw_meta) > MAX_CODEX_LINE_BYTES:
                        break
                    consumed += len(raw_meta)
                    if json_nesting_exceeds(raw_meta):
                        continue
                    try:
                        meta = json.loads(raw_meta)
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if meta.get("type") == "session_meta" and isinstance(meta.get("payload"), dict):
                        declared_session = str(meta["payload"].get("id") or "").strip()
                        declared_cwd = meta["payload"].get("cwd")
                        break
                if not declared_session or not declared_cwd:
                    raise ValueError("Codex session has no valid session metadata")
                reject_windows_network_path(expected_project_root)
                expected_root = expected_project_root.expanduser().resolve()
                try:
                    reject_windows_network_path(str(declared_cwd))
                    Path(str(declared_cwd)).expanduser().resolve().relative_to(expected_root)
                except ValueError:
                    if int(binding_start_offset) <= 0:
                        raise ValueError("Codex session is not bound to the canonical project root")
                    handle.seek(int(binding_start_offset))
                    raw_binding = handle.readline(MAX_CODEX_LINE_BYTES + 1)
                    try:
                        if json_nesting_exceeds(raw_binding):
                            raise ValueError
                        binding_row = json.loads(raw_binding)
                        binding_cwd = binding_row.get("payload", {}).get("cwd")
                        if binding_row.get("type") != "turn_context" or not binding_cwd:
                            raise ValueError
                        reject_windows_network_path(str(binding_cwd))
                        Path(str(binding_cwd)).expanduser().resolve().relative_to(expected_root)
                    except (AttributeError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                        raise ValueError("Codex session rebind marker is not bound to the canonical project root") from exc
                    bound_to_project = True
                else:
                    bound_to_project = True
                if session_id and declared_session != stream_id:
                    raise ValueError("Codex session identity changed after discovery")
                start = max(start, max(0, int(binding_start_offset)))
            if backlog_tail_bytes is not None and file_size - start > max(1, int(backlog_tail_bytes)):
                previous_cursor = start
                handle.seek(file_size - max(1, int(backlog_tail_bytes)))
                handle.readline()
                start = handle.tell()
                marker = append_event(
                    conn, project, stream_id, f"truncated:{previous_cursor}:{start}", "history_truncated",
                    {"from_cursor": previous_cursor, "to_cursor": start, "skipped_bytes": start - previous_cursor, "retained_tail_bytes": file_size - start},
                source="continuity-daemon", verification_status="unverified",
                _commit=False, _project_id=project_id,
            )
                inserted += int(marker["inserted"])
            handle.seek(start)
            while processed < max_events:
                offset = handle.tell()
                raw_line = handle.readline(MAX_CODEX_LINE_BYTES + 1)
                if not raw_line:
                    break
                if len(raw_line) > MAX_CODEX_LINE_BYTES and not raw_line.endswith(b"\n"):
                    digest = hashlib.sha256(raw_line)
                    total = len(raw_line)
                    complete_record = False
                    while True:
                        chunk = handle.readline(65_536)
                        if not chunk:
                            break
                        digest.update(chunk)
                        total += len(chunk)
                        if chunk.endswith(b"\n"):
                            complete_record = True
                            break
                    if not complete_record:
                        handle.seek(offset)
                        break
                    processed += 1
                    result = append_event(
                        conn, project, stream_id, str(offset), "oversized_record",
                        {"source_bytes": total, "stored": False}, source="codex-jsonl",
                        source_hash=digest.hexdigest(), verification_status="unverified",
                        _commit=False, _project_id=project_id,
                    )
                    inserted += int(result["inserted"])
                    bound_to_project = False
                    continue
                if not raw_line.endswith(b"\n"):
                    handle.seek(offset)
                    break
                processed += 1
                line = raw_line.decode("utf-8", errors="replace")
                if json_nesting_exceeds(raw_line):
                    ignored += 1
                    bound_to_project = False
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    ignored += 1
                    bound_to_project = False
                    continue
                if expected_project_root is not None and payload.get("type") == "turn_context":
                    body = payload.get("payload") if isinstance(payload.get("payload"), dict) else {}
                    cwd = body.get("cwd")
                    if cwd:
                        try:
                            reject_windows_network_path(str(cwd))
                            Path(str(cwd)).expanduser().resolve().relative_to(expected_root)
                        except ValueError:
                            bound_to_project = False
                        else:
                            bound_to_project = True
                    ignored += 1
                    continue
                if not bound_to_project:
                    ignored += 1
                    continue
                mapped = _codex_event(payload)
                if mapped is None:
                    ignored += 1
                    continue
                event_type, event_payload = mapped
                event_payload = _bound_event_value(_redact_event_value(event_payload))
                digest = hashlib.sha256(raw_line).hexdigest()
                result = append_event(
                    conn, project, stream_id, str(offset), event_type, event_payload,
                    source="codex-jsonl", source_hash=digest,
                    verification_status="unverified", occurred_at=payload.get("timestamp"),
                    _commit=False, _project_id=project_id,
                )
                inserted += int(result["inserted"])
            end = handle.tell()
            final_opened = os.fstat(handle.fileno())
            final_path = path.stat()
            if (
                final_opened.st_dev != opened.st_dev
                or final_opened.st_ino != opened.st_ino
                or final_opened.st_nlink > 1
                or final_path.st_dev != final_opened.st_dev
                or final_path.st_ino != final_opened.st_ino
            ):
                raise ValueError("Codex session changed identity while it was being ingested")
            file_size = final_opened.st_size
            file_mtime_ns = final_opened.st_mtime_ns
        except Exception:
            conn.execute("ROLLBACK TO SAVEPOINT codex_jsonl_ingest")
            conn.execute("RELEASE SAVEPOINT codex_jsonl_ingest")
            raise
    source_hash = hashlib.sha256(f"{file_size}:{file_mtime_ns}".encode("ascii")).hexdigest()
    conn.execute(
        """
        INSERT INTO adapter_cursors(project_id, adapter, stream_id, cursor, source_path, source_hash, updated_at)
        VALUES (?, 'codex-jsonl', ?, ?, ?, ?, ?)
        ON CONFLICT(project_id, adapter, stream_id) DO UPDATE SET
            cursor=excluded.cursor, source_path=excluded.source_path,
            source_hash=excluded.source_hash, updated_at=excluded.updated_at
        """,
        (project_id, stream_id, end, str(path), source_hash, now_iso()),
    )
    conn.execute("RELEASE SAVEPOINT codex_jsonl_ingest")
    conn.commit()
    return {
        "status": "ok", "project": project, "session_id": stream_id,
        "cursor": end, "source_bytes": file_size, "complete": end >= file_size,
        "processed": processed, "inserted": inserted, "ignored": ignored,
    }


def _transition_checkpoint(conn, project, previous, trigger, session, next_action=""):
    from .db import save_checkpoint

    # A transition advances the fence, not the authority of the prior checkpoint.
    return save_checkpoint(
        conn, project, previous["objective"], verified_evidence=previous["verified_evidence"],
        remaining_gaps=previous["remaining_gaps"], next_action=next_action or previous["next_action"],
        prohibited_repetition=previous["prohibited_repetition"], expected_version=previous["version"],
        source=previous["source"], trigger=trigger, session_id=session, _commit=False,
    )


def record_transition(conn, project, *, session, cursor, kind, subject, state, actor, scope,
                      observed_at, path=None, sha256=None, expected=None, observed=None, exit_code=None,
                      ffprobe=None):
    """Record an operator-supplied observation, never an executable authorization."""
    record = observations.observation(
        kind, subject, state, actor, scope, observed_at, path=path, sha256=sha256,
        expected=expected, observed=observed, exit_code=exit_code,
    )
    if ffprobe is not None:
        if (kind != "render" or state != "completed" or not path or observed is not None
                or not isinstance(expected, dict) or set(expected) != {"width", "height"}):
            raise ValueError("a completed render, expected dimensions and hashed output are required")
        root_row = conn.execute("SELECT root_path FROM projects WHERE name=?", (project,)).fetchone()
        if not root_row or not root_row[0]:
            raise ValueError("no bound project")
        dimensions = observations.probe_render(Path(root_row[0]), path, sha256, ffprobe)
        record["observed_digest"] = observations._settings(dimensions)
        record["dimensions_probed"] = True
        record["dimensions"] = dimensions
    if _redact_event_value(record) != record:
        raise ValueError("sensitive observation rejected")
    session = _bounded_identifier("session", session, MAX_SESSION_ID_CHARS)
    cursor = _bounded_identifier("cursor", cursor, MAX_CURSOR_CHARS)
    if _redact_event_value([session, cursor]) != [session, cursor]:
        raise ValueError("sensitive identifiers rejected")
    serialized = _json_text(record)
    digest = hashlib.sha256(serialized.encode()).hexdigest()
    item_type = "observation:" + kind
    key = _json_text([scope, subject])
    if conn.in_transaction:
        raise ValueError("transition requires a dedicated writer transaction")
    init_continuity_schema(conn)
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT id,root_path FROM projects WHERE name=?", (project,)).fetchone()
        if not row:
            raise ValueError("unknown project")
        pid = row["id"]
        prior = conn.execute(
            "SELECT id,source_hash,source,payload_json FROM session_events "
            "WHERE project_id=? AND session_id=? AND cursor=?", (pid, session, cursor)
        ).fetchone()
        if prior:
            if (prior["source"] != "local-observation" or prior["source_hash"] != digest
                    or prior["payload_json"] != serialized):
                raise ValueError("transition cursor conflict")
            return {"status": "ok", "inserted": False, "event_id": prior["id"]}
        checkpoint = latest_checkpoint(conn, project, initialize_schema=False)
        if checkpoint_reasons(conn, project, checkpoint) or checkpoint["source"] != "operator":
            raise ValueError("establish a fresh, reviewed operator checkpoint before transitions")
        current = conn.execute(
            "SELECT metadata_json FROM work_items WHERE project_id=? AND item_type=? AND external_id=?",
            (pid, item_type, key),
        ).fetchone()
        if current:
            previous = json.loads(current[0])["record"]
            if observations.observed_time(previous["observed_at"]) > observations.observed_time(observed_at):
                raise ValueError("out-of-order transition")
        root = Path(row["root_path"]) if row["root_path"] else None
        if path:
            checked_path(root, path)
        problem = observations.conflict(root, record, [observations.MAX_PROOF_BYTES])
        event = append_event(
            conn, project, session, cursor, kind, record, source="local-observation", source_hash=digest,
            occurred_at=record["observed_at"], _commit=False, _project_id=pid,
        )
        conn.execute(
            "INSERT INTO work_items(project_id,item_type,external_id,decision,metadata_json,updated_at) "
            "VALUES (?,?,?,?,?,?) ON CONFLICT(project_id,item_type,external_id) DO UPDATE SET "
            "decision=excluded.decision,metadata_json=excluded.metadata_json,updated_at=excluded.updated_at",
            (pid, item_type, key, state, _json_text({"event_id": event["event_id"], "record": record}), now_iso()),
        )
        saved = _transition_checkpoint(conn, project, checkpoint, "transition:" + kind, session)
        return {**event, "version": saved["checkpoint"]["version"], "handoff_digest": saved["handoff_digest"],
                "evidence_conflict": problem, "authorization_granted": False}


def upsert_work_item(
    conn, project: str, item_type: str, external_id: str, *, local_path: str | None = None,
    qa_state: str = "unknown", decision: str = "pending", attempt_count: int = 0,
    fallback: str = "", next_action: str = "", metadata: dict[str, Any] | None = None,
) -> dict:
    if item_type.casefold().startswith("observation:"):
        raise ValueError("reserved operational item type")
    init_continuity_schema(conn)
    project_id = ensure_project(conn, project)
    if local_path:
        root_row = conn.execute("SELECT root_path FROM projects WHERE id = ?", (project_id,)).fetchone()
        if not root_row or not root_row["root_path"]:
            raise ValueError("project has no canonical root for a local work-item path")
        try:
            checked_path(Path(root_row["root_path"]), local_path)
        except (ValueError, OSError, RuntimeError) as exc:
            raise ValueError("work-item path escapes the canonical project root") from exc
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        previous = latest_checkpoint(conn, project, initialize_schema=False)
        can_advance = previous and not checkpoint_reasons(conn, project, previous)
        values = (local_path, qa_state, decision, max(0, int(attempt_count)), fallback, next_action,
                  _json_text(_redact_event_value(metadata or {})))
        existing = conn.execute(
            "SELECT local_path,qa_state,decision,attempt_count,fallback,next_action,metadata_json "
            "FROM work_items WHERE project_id=? AND item_type=? AND external_id=?",
            (project_id, item_type, external_id),
        ).fetchone()
        result = {"status": "ok", "project": project, "item_type": item_type, "external_id": external_id}
        if existing and tuple(existing) == values:
            return result
        _write_item(conn, project_id, item_type, external_id, values)
        from uuid import uuid4
        append_event(
            conn, project, "work-items", uuid4().hex, "work_item",
            {"item_type": item_type, "external_id": external_id, "qa_state": qa_state,
             "decision": decision, "attempt_count": values[3], "fallback": fallback, "next_action": next_action},
            source_hash=hashlib.sha256(_json_text(values).encode()).hexdigest(),
            _commit=False, _project_id=project_id,
        )
        if can_advance:
            _transition_checkpoint(conn, project, previous, "work_item", "work-items", next_action)
        return result


def _write_item(conn, project_id, item_type, external_id, values):
    conn.execute(
        """
        INSERT INTO work_items(project_id, item_type, external_id, local_path, qa_state, decision,
            attempt_count, fallback, next_action, metadata_json, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(project_id, item_type, external_id) DO UPDATE SET
            local_path=excluded.local_path, qa_state=excluded.qa_state, decision=excluded.decision,
            attempt_count=excluded.attempt_count, fallback=excluded.fallback,
            next_action=excluded.next_action, metadata_json=excluded.metadata_json, updated_at=excluded.updated_at
        """,
        (project_id, item_type, external_id, *values, now_iso()),
    )


def reconcile_work_items(
    conn,
    project: str,
    *,
    initialize_schema: bool = True,
    ledger: str | None = None,
) -> dict:
    if initialize_schema:
        init_continuity_schema(conn)
        project_id = ensure_project(conn, project)
    else:
        project_row = conn.execute(
            "SELECT id FROM projects WHERE name = ?",
            (project,),
        ).fetchone()
        if project_row is None:
            raise ValueError(f"unknown project: {project}")
        project_id = int(project_row["id"])
    root_row = conn.execute("SELECT root_path FROM projects WHERE id = ?", (project_id,)).fetchone()
    root = Path(root_row["root_path"]) if root_row and root_row["root_path"] else None
    coverage, conflicts, accepted_paths = reconcile_ledgers(conn, project_id, root, ledger=ledger)
    budget = [observations.MAX_PROOF_BYTES * 2]
    items = []
    rows = ()
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='work_items'").fetchone():
        rows = conn.execute(
            "SELECT * FROM work_items WHERE project_id = ? ORDER BY item_type, external_id LIMIT ?",
            (project_id, MAX_WORK_ITEMS + 1),
        )
    for row in rows:
        if len(items) == MAX_WORK_ITEMS:
            coverage["complete"] = False
            conflicts.append({"type": "work_item_limit"})
            break
        item = dict(row)
        if item["item_type"].startswith("observation:"):
            try:
                metadata = json.loads(item["metadata_json"])
                record = metadata["record"]
                evidence = conn.execute(
                    "SELECT source_hash,payload_json FROM session_events WHERE project_id=? AND id=? "
                    "AND source='local-observation'", (project_id, metadata["event_id"]),
                ).fetchone()
                if (not evidence or evidence["payload_json"] != _json_text(record)
                        or evidence["source_hash"] != hashlib.sha256(_json_text(record).encode()).hexdigest()
                        or record["state"] != item["decision"]
                        or "observation:" + record["kind"] != item["item_type"]
                        or _json_text([record["scope"], record["subject"]]) != item["external_id"]):
                    raise ValueError("observation mismatch")
                problem = observations.conflict(root, record, budget)
            except (TypeError, KeyError, ValueError, RecursionError):
                problem = "invalid_operational_evidence"
                coverage["complete"] = False
            if problem:
                conflicts.append({"type": problem, "external_id": item["external_id"]})
        elif item["decision"] in {"running", "queued"}:
            conflicts.append({"type": "active_external_workflow", "external_id": item["external_id"]})
        elif (item["item_type"] == "asset" and item["decision"] in {"accepted", "approved", "complete"}
              and not item["local_path"]):
            coverage["complete"] = False
            conflicts.append({"type": "accepted_path_unregistered", "external_id": item["external_id"]})
        local_path = item.get("local_path")
        exists = None
        resolved = None
        if local_path:
            try:
                resolved = checked_path(root, local_path)
                exists = resolved.is_file()
                if (resolved in accepted_paths and item["item_type"] == "asset"
                        and item["decision"] not in {"accepted", "approved", "complete"}):
                    conflicts.append({"type": "ledger_decision_conflict", "external_id": item["external_id"]})
            except (OSError, ValueError, RuntimeError):
                coverage["complete"] = False
                conflicts.append({"type": "unsafe_work_item_path"})
            if not exists and item["decision"] in {"accepted", "approved", "complete"}:
                conflicts.append({"external_id": item["external_id"], "type": "accepted_file_missing", "path": local_path})
            if exists and item["qa_state"] not in {"passed", "approved", "verified"}:
                conflicts.append({"external_id": item["external_id"], "type": "file_exists_without_passed_qa", "path": local_path})
        if not item["item_type"].startswith("observation:") and (
            item["decision"] in {"blocked", "pending"} or item["qa_state"] in {"failed", "blocked"}
        ):
            conflicts.append({"type": "unresolved_transition", "external_id": item["external_id"]})
        item["exists"] = exists
        item["resolved_path"] = str(resolved) if resolved else None
        item.pop("metadata_json", None)
        items.append(item)
    coverage["registered"] = len(items)
    return {"status": "ok", "project": project, "items": items, "coverage": coverage,
            "conflicts": conflicts, "conflict_count": len(conflicts)}


def continuation_warnings(conn, project, checkpoint):
    """A narrow session-start check; never serialize a private conflict to a host."""
    warnings = checkpoint_reasons(conn, project, checkpoint)
    reconciliation = reconcile_work_items(conn, project, initialize_schema=False)
    if not reconciliation["coverage"]["complete"]:
        warnings.append("incomplete_operational_coverage")
    if reconciliation["conflict_count"]:
        warnings.append("work_state_conflicts")
    return warnings


def resume_task(conn, project, task, *, active_root=None, deep=False, target=None):
    """Explicit local session-start gate. Retrieval is advisory, not approval."""
    from .context import build_context_pack
    from .db import stale_check
    from .recovery import next_step, revision_scope

    if not conn.execute("PRAGMA query_only").fetchone()[0]:
        raise ValueError("resume requires a query-only connection")
    snapshot = conn.execute("PRAGMA data_version").fetchone()[0]
    scope = revision_scope(conn, project, target, check_dirty=True)
    if scope["blocked"]:
        reasons = [scope["state"]]
        return {"status": "blocked", "safe_to_resume": False, "scope": scope,
                "reasons": reasons, "next_action": next_step(reasons), "can_act": False}
    readiness = operational_readiness(conn, project, active_root=active_root, read_only=True,
                                      target=target, include_event_count=False)
    reasons = list(readiness["reasons"])
    if not readiness["integrity"]["binding"]["ready"]:
        return {"status": "blocked", "safe_to_resume": False, "reasons": reasons,
                "can_act": False, "next_action": next_step(["wrong_checkout"])}
    freshness = stale_check(conn, project, active_root=active_root, deep=deep,
                            refresh_hashes=deep, detail_limit=0)
    if freshness["state"] != "fresh":
        reasons.append("live_sources_not_fresh")
    diagnostics = {}
    context = build_context_pack(conn, task, project, diagnostics=diagnostics, target=target)
    if diagnostics["scope"] != scope or revision_scope(conn, project, target, check_dirty=True) != scope:
        reasons.append("concurrent_change")
        context = ""
    if diagnostics["relevance"]["state"] != "sufficient":
        reason = diagnostics["relevance"]["reason"]
        reasons.append(reason if reason in {"index_evidence_changed", "index_evidence_unverified"}
                       else "insufficient_task_evidence")
    if conn.execute("PRAGMA data_version").fetchone()[0] != snapshot and "concurrent_change" not in reasons:
        reasons.append("concurrent_change")
    return {"status": "blocked" if reasons else "ok", "safe_to_resume": not reasons,
            "can_act": False, "next_action": next_step(reasons) if reasons else "Review the handoff for this task.",
            "reasons": reasons, "freshness": freshness, "coverage": readiness["coverage"],
            "conflicts": readiness["work_state_conflicts"], "latest_checkpoint": readiness["latest_checkpoint"],
            "context_pack": context, **diagnostics}


def operational_readiness(
    conn, project: str, *, lifecycle: dict | None = None, include_event_count: bool = True,
    active_root: str | Path | None = None,
    repository_inspection: RepositoryInspection | None = None,
    database_quick_check: str | None = None,
    read_only: bool = False,
    target: str | None = None,
) -> dict:
    if read_only:
        project_row = conn.execute(
            "SELECT id FROM projects WHERE name = ?",
            (project,),
        ).fetchone()
        if project_row is None:
            raise ValueError(f"unknown project: {project}")
        project_id = int(project_row["id"])
    else:
        init_continuity_schema(conn)
        project_id = ensure_project(conn, project)
    checkpoint = latest_checkpoint(
        conn,
        project,
        initialize_schema=not read_only,
    )
    reconciliation = reconcile_work_items(
        conn,
        project,
        initialize_schema=not read_only,
    )
    integrity = integrity_diagnostics(
        conn,
        project=project,
        active_root=active_root,
        repository_inspection=repository_inspection,
        quick_check_result=database_quick_check,
        initialize_schema=not read_only,
        inspect_repository=not read_only,
    )
    temporal = temporal_readiness(
        conn,
        project=project,
        initialize_schema=not read_only,
    )
    has_events = bool(conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_events'"
    ).fetchone())
    event_count = (
        int(conn.execute("SELECT COUNT(*) AS c FROM session_events WHERE project_id = ?", (project_id,)).fetchone()["c"])
        if has_events else 0
    ) if include_event_count else None
    reasons = checkpoint_reasons(conn, project, checkpoint)
    from .recovery import revision_scope

    scope = revision_scope(conn, project, target)
    if scope["blocked"]:
        reasons.append(scope["state"])
    if checkpoint and checkpoint.get("source") == "agent":
        reasons.append("unverified_agent_checkpoint")
    elif checkpoint and checkpoint.get("source") == "continuity-daemon":
        reasons.append("automatic_checkpoint_needs_review")
        truncated = not has_events or conn.execute(
            "SELECT 1 FROM session_events WHERE project_id = ? AND event_type = 'history_truncated' LIMIT 1",
            (project_id,),
        ).fetchone()
        if truncated:
            reasons.append("continuity_history_truncated")
    if any(v["type"] == "active_external_workflow" for v in reconciliation["conflicts"]):
        reasons.append("active_external_workflow")
    coverage = reconciliation.get("coverage") or {"complete": False, "scope": "unknown"}
    if not coverage.get("complete"):
        reasons.append("incomplete_operational_coverage")
    if reconciliation["conflict_count"]:
        reasons.append("work_state_conflicts")
    if not integrity["operationally_ready"]:
        reasons.append("project_integrity")
    if not temporal["ledger_intact"]:
        reasons.append("truth_ledger_integrity")
    if temporal["high_impact_contradiction_count"]:
        reasons.append("truth_contradictions")
    if temporal["failed_critical_validator_count"]:
        reasons.append("truth_validator_failures")
    if temporal["expired_accepted_claim_count"]:
        reasons.append("truth_expired_accepted_claims")
    manual_continuation_ready = not reasons
    from .trusted_lifecycle import derive_continuation_health

    continuation_health = derive_continuation_health(
        lifecycle,
        manual_checkpoint_available=manual_continuation_ready,
    )
    reasons.extend(continuation_health["reason_codes"])
    continuation_ready = not reasons
    return {
        "status": "ok",
        "project": project,
        "database_healthy": integrity.get("sqlite_quick_check") == "ok" and bool(integrity.get("schema_current")),
        "continuation_ready": continuation_ready,
        "manual_continuation_ready": manual_continuation_ready,
        "revision_state": scope["state"],
        "automatic_capture_ready": continuation_health["automatic_capture_ready"],
        "continuation_health": continuation_health,
        "operational_state": "ready" if continuation_ready else "operationally_not_ready",
        "reasons": reasons,
        "latest_checkpoint": checkpoint,
        "event_count": event_count,
        "work_state_conflicts": reconciliation["conflicts"],
        "coverage": coverage,
        "integrity": integrity,
        "temporal_truth": temporal,
        "continuity": lifecycle,
    }
