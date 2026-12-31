"""Versioned private handoffs. Reads never create, upgrade or restore database state."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json

MAX_CHECKPOINT_AGE = timedelta(days=7)
MAX_WORK_ITEMS = 512
MAX_WORK_BYTES = 256 * 1024


def _has(conn, table):
    return bool(conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone())


def _digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _manifest(conn, pid):
    row = conn.execute("SELECT digest FROM repo_manifests WHERE project_id=?", (pid,)).fetchone()
    return row[0] if row else None


def _event_id(conn, pid):
    if not _has(conn, "session_events"):
        return 0
    return conn.execute("SELECT COALESCE(MAX(id),0) FROM session_events WHERE project_id=?", (pid,)).fetchone()[0]


def _work_snapshot(conn, pid):
    digest = hashlib.sha256()
    snapshot = []
    size = 0
    if _has(conn, "work_items"):
        for row in conn.execute(
            "SELECT * FROM work_items WHERE project_id=? ORDER BY item_type,external_id LIMIT ?",
            (pid, MAX_WORK_ITEMS + 1),
        ):
            item = dict(row)
            encoded = json.dumps(item, sort_keys=True).encode()
            size += len(encoded)
            if len(snapshot) == MAX_WORK_ITEMS or size > MAX_WORK_BYTES:
                return None, []
            digest.update(encoded + b"\n")
            metadata = item.pop("metadata_json")
            if item["item_type"].startswith("observation:"):
                try:
                    proof = json.loads(metadata)
                    item.update(observation=proof["record"], event_id=proof["event_id"])
                except (KeyError, TypeError, ValueError, RecursionError):
                    return None, []
            snapshot.append(item)
    return digest.hexdigest(), snapshot


def seal_checkpoint(conn, project, pid, checkpoint_id, fence):
    """Part of the checkpoint transaction, including daemon interruption saves."""
    if not conn.in_transaction:
        raise ValueError("handoff requires checkpoint transaction")
    # Optional operational extension, like session_events. Never use executescript
    # here: it would commit the checkpoint before its seal was durable.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS operational_handoffs(
            project_id INTEGER NOT NULL REFERENCES projects(id),
            version INTEGER NOT NULL, checkpoint_id INTEGER UNIQUE NOT NULL REFERENCES checkpoints(id),
            body TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(project_id, version))
    """)
    for operation in ("UPDATE", "DELETE"):
        conn.execute(f"""
            CREATE TRIGGER IF NOT EXISTS handoff_no_{operation} BEFORE {operation}
            ON operational_handoffs BEGIN SELECT RAISE(ABORT,'immutable handoff'); END
        """)
    checkpoint = dict(conn.execute("SELECT * FROM checkpoints WHERE id=?", (checkpoint_id,)).fetchone())
    previous = conn.execute(
        "SELECT digest FROM operational_handoffs WHERE project_id=? ORDER BY version DESC LIMIT 1", (pid,)
    ).fetchone()
    work_digest, work_state = _work_snapshot(conn, pid)
    body = json.dumps({
        "format": 1, "project": project, "checkpoint": checkpoint,
        "previous": previous[0] if previous else None, "capture_fence": fence,
        "manifest": _manifest(conn, pid), "event_id": _event_id(conn, pid),
        "memory_id": conn.execute(
            "SELECT COALESCE(MAX(id), 0) FROM memories WHERE project_id=?", (pid,)
        ).fetchone()[0],
        "work_digest": work_digest, "work_state": work_state,
        "work_state_complete": work_digest is not None,
    }, sort_keys=True, separators=(",", ":"))
    digest = _digest(body)
    conn.execute(
        "INSERT INTO operational_handoffs(project_id,version,checkpoint_id,body,digest) VALUES(?,?,?,?,?)",
        (pid, checkpoint["version"], checkpoint_id, body, digest),
    )
    return digest


def recover_handoff(conn, project, *, version=None, expected_digest=None):
    """Verify the selected snapshot, its immediate predecessor link and live checkpoint."""
    if not _has(conn, "operational_handoffs"):
        raise ValueError("no sealed handoff")
    row = conn.execute(
        "SELECT h.* FROM operational_handoffs h JOIN projects p ON p.id=h.project_id "
        "WHERE p.name=? AND (? IS NULL OR version=?) ORDER BY version DESC LIMIT 1",
        (project, version, version),
    ).fetchone()
    if not row or _digest(row["body"]) != row["digest"] or (
        expected_digest is not None and expected_digest != row["digest"]
    ):
        raise ValueError("handoff missing or digest mismatch")
    pid = row["project_id"]
    body = json.loads(row["body"])
    prior = conn.execute(
        "SELECT digest,body FROM operational_handoffs WHERE project_id=? AND version<? ORDER BY version DESC LIMIT 1",
        (pid, row["version"]),
    ).fetchone()
    checkpoint = conn.execute(
        "SELECT * FROM checkpoints WHERE project_id=? AND id=?", (pid, row["checkpoint_id"])
    ).fetchone()
    if (not checkpoint or body["format"] != 1 or body["project"] != project
            or body["checkpoint"] != dict(checkpoint) or checkpoint["version"] != row["version"]
            or body["previous"] != (prior["digest"] if prior else None)
            or prior and _digest(prior["body"]) != prior["digest"]):
        raise ValueError("handoff evidence mismatch")
    latest = conn.execute("SELECT MAX(version) FROM checkpoints WHERE project_id=?", (pid,)).fetchone()[0]
    return {"status": "verified", "digest": row["digest"], "historical": latest != row["version"], **body}


def checkpoint_reasons(conn, project, checkpoint):
    if not checkpoint:
        return ["no_structured_checkpoint"]
    pid = conn.execute("SELECT id FROM projects WHERE name=?", (project,)).fetchone()[0]
    reasons = []
    try:
        stamp = datetime.fromisoformat(checkpoint["updated_at"])
        age = datetime.now(timezone.utc) - stamp
        latest = conn.execute(
            "SELECT MAX(updated_at) FROM sources WHERE project_id=? AND kind='file'", (pid,)
        ).fetchone()[0]
        if (age > MAX_CHECKPOINT_AGE or age < -timedelta(minutes=5)
                or latest and datetime.fromisoformat(latest) > stamp):
            reasons.append("stale_checkpoint")
    except (ValueError, TypeError, KeyError):
        reasons.append("stale_checkpoint")
    if not _has(conn, "operational_handoffs") or not conn.execute(
        "SELECT 1 FROM operational_handoffs WHERE project_id=?", (pid,)
    ).fetchone():
        return reasons + ["unsealed_checkpoint"]
    try:
        handoff = recover_handoff(conn, project, version=checkpoint["version"])
    except (ValueError, TypeError, KeyError):
        return reasons + ["handoff_integrity"]
    if handoff["historical"] or handoff["manifest"] != _manifest(conn, pid):
        if "stale_checkpoint" not in reasons:
            reasons.append("stale_checkpoint")
    current_digest, _ = _work_snapshot(conn, pid)
    if not current_digest or not handoff["work_state_complete"]:
        reasons.append("work_snapshot_incomplete")
    elif handoff["work_digest"] != current_digest:
        reasons.append("work_state_changed")
    pending_session = _has(conn, "session_events") and conn.execute(
        "SELECT 1 FROM session_events WHERE project_id=? AND id>? AND event_type IN "
        "('approval','decision','tool','tool_event','tool_outcome','blocker','export','job','render','browser','work_item') LIMIT 1",
        (pid, handoff["event_id"]),
    ).fetchone()
    pending_capture = _has(conn, "capture_events") and conn.execute(
        "SELECT 1 FROM capture_events WHERE project_id=? AND project_sequence>? AND event_name IN "
        "('user.approval.v1','user.decision.v1','tool.completed.v1','tool.failed.v1') LIMIT 1",
        (pid, handoff["capture_fence"]),
    ).fetchone()
    # Passport decisions are recorded as memories, not session events. Use an
    # insertion fence because timestamps have only second precision.
    pending_decision = conn.execute(
        "SELECT 1 FROM memories m JOIN memory_provenance p ON p.memory_id=m.id "
        "WHERE m.project_id=? AND m.id>? AND m.type='decision' AND m.status='active' "
        "AND (? IS NOT NULL OR m.created_at>?) AND CASE WHEN json_valid(p.metadata_json) "
        "THEN json_extract(p.metadata_json, '$.source')='passport-operator' ELSE 0 END LIMIT 1",
        (pid, handoff.get("memory_id", 0), handoff.get("memory_id"), checkpoint["updated_at"]),
    ).fetchone()
    if pending_session or pending_capture or pending_decision:
        reasons.append("checkpoint_required")
    return reasons
