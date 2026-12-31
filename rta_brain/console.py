import base64
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import tomllib
import webbrowser
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer
from urllib.parse import parse_qs, urlparse

from .capture import (
    bind_session,
    close_session_binding,
    control_capture_retention,
    delete_capture_content,
    export_capture_events,
    list_capture_policies,
    list_capture_sources,
    register_policy,
    retire_capture_policy,
    set_capture_source_state,
)
from .capture_control import (
    capture_diagnostics,
    capture_replay,
    capture_status_report,
)
from .capture_daemon import start_capture, stop_capture
from .capture_types import CapturePolicy
from .cognition import cognition_snapshot, reconcile_observation, record_observation
from .context import build_context_pack, build_continuation_prompt
from .context_host import (
    audit_context_for_operator,
    authorize_context_contract,
    build_task_contract,
    compile_context_for_agent,
    ensure_context_agent_profile,
    explain_context_for_agent,
    record_context_outcome_for_operator,
    revoke_context_compilation_grant,
)
from .continuity import operational_readiness
from .continuity_daemon import continuity_status, start_continuity, stop_continuity
from .db import (
    SCHEMA_VERSION,
    attach_memory_provenance,
    connect,
    get_project_settings,
    graph,
    graph_query,
    ingest_repo,
    init_schema,
    integrity_diagnostics,
    latest_checkpoint,
    project_binding_status,
    reflect,
    remember,
    save_checkpoint,
    search,
    stale_check,
    update_project_settings,
)
from .diagnostics import retrieval_diagnostics
from .federation_crypto import import_public_identity, load_identity
from .federation_daemon import (
    apply_federation_sync_daemon_operation,
    federation_sync_status,
    preview_federation_sync_daemon_operation,
)
from .federation_operator import (
    apply_federation_operation,
    federation_inventory,
    preview_federation_operation,
)
from .governance import (
    build_operational_context,
    create_policy,
    list_policies,
    list_receipts,
    preflight,
    retire_policy,
)
from .hooks import install_git_hooks, uninstall_git_hooks
from .lifecycle import apply_memory_feedback, run_conservative_decay
from .multimodal import (
    add_derivation,
    delete_media,
    export_multimodal_manifest,
    ingest_media,
    list_multimodal_derivations,
    list_multimodal_evidence,
    purge_expired_media,
    redact_derivation,
    set_media_retention,
    verify_multimodal_source,
)
from .parsers import ParserRegistry
from .passport import local_passport_preview, passport_snapshot
from .impact import impact_preview, impact_report, limit_impact_connection
from .platform_paths import canonicalize_system_root_alias
from .portability import (
    export_bundle,
    import_bundle,
    inspect_bundle,
    snapshot_create,
    snapshot_create_encrypted,
    snapshot_keygen,
    snapshot_passphrase_keygen,
    snapshot_restore_encrypted,
    snapshot_verify,
    snapshot_verify_encrypted,
)
from .project import (
    mcp_config_payload,
    mcp_doctor,
    runtime_shell,
    shell_cli_command,
)
from .repository import (
    canonical_root,
    canonical_root_key,
    inspect_repository,
    trusted_git_candidates,
)
from .runtime_control import is_safe_regular_file, read_secret
from .temporal import (
    append_claim,
    attach_evidence,
    change_claim_state,
    define_validator,
    observe_repository_anchor,
    rebuild_projections,
    record_abstention,
    redact_truth_for_operator,
    relate_claims,
    revise_claim,
    run_validator,
    truth_as_of,
    truth_at_commit,
    truth_current,
    truth_diff,
    truth_explain,
    truth_history,
    truth_overview,
    validator_history,
    verify_ledger,
)
from .trusted_lifecycle import (
    DatabaseCheckTimeout,
    LifecycleOperationInProgressError,
    StaleLifecyclePlanError,
    _database_stat_signature,
    _verified_quick_check,
    apply_lifecycle,
    inspect_lifecycle,
    plan_lifecycle,
    plan_remove_lifecycle,
    plan_repair_lifecycle,
    plan_stop_lifecycle,
    remove_lifecycle,
    repair_lifecycle,
    stop_lifecycle,
    verify_lifecycle,
)
from .watch_daemon import start_watcher, stop_watcher, watcher_status
from .workspaces import (
    add_project_to_workspace,
    create_workspace,
    delete_workspace,
    get_workspace,
    list_workspaces,
    remove_project_from_workspace,
    search_workspace,
    workspace_health,
)


class _DestinationConfirmationLedger:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._consumed: dict[str, int] = {}

    def consume(self, confirmation: str, *, expires_at: int, now: int) -> bool:
        with self._lock:
            self._consumed = {
                token: expiry
                for token, expiry in self._consumed.items()
                if expiry >= now
            }
            if confirmation in self._consumed:
                return False
            self._consumed[confirmation] = expires_at
            return True


@dataclass(frozen=True)
class ConsoleConfig:
    tool_root: Path
    brain_dir: Path
    default_db: Path | None = None
    default_project: str | None = None
    capability_token: str = field(default_factory=lambda: secrets.token_urlsafe(32), repr=False)
    instance_id: str | None = None
    sessions_root: Path | None = None
    federation_identity_root: Path | None = field(default=None, repr=False)
    federation_passphrase_file: Path | None = field(default=None, repr=False)
    destination_confirmation_ledger: _DestinationConfirmationLedger = field(
        default_factory=_DestinationConfirmationLedger,
        repr=False,
        compare=False,
    )
    destination_confirmation_context: str = field(
        default_factory=lambda: secrets.token_urlsafe(24),
        repr=False,
        compare=False,
    )


MAX_REQUEST_BYTES = 1_048_576
MAX_TREE_ITEMS = 500
MAX_FILE_PREVIEW_CHARS = 20_000
DESTINATION_CONFIRMATION_TTL_SECONDS = 300
HEALTH_SCAN_BUDGET_SECONDS = 5.0


class DestinationConfirmationRequired(PermissionError):
    def __init__(self, preview: dict):
        super().__init__("destination is outside the private brain directory; confirm the exact preview")
        self.preview = preview


def _capture_policy_from_payload(payload: dict) -> CapturePolicy:
    profile = str(payload.get("profile", "continuity")).strip().lower()
    if profile == "metadata-only":
        base = CapturePolicy.metadata_only()
    elif profile == "continuity":
        base = CapturePolicy.continuity()
    elif profile == "forensic":
        base = CapturePolicy(profile="forensic", retain_payloads=True)
    else:
        raise ValueError("capture policy profile must be metadata-only, continuity, or forensic")
    retain_payloads = payload.get("retain_payloads", base.retain_payloads)
    if type(retain_payloads) is not bool:
        raise ValueError("retain_payloads must be a boolean")
    return CapturePolicy(
        profile=base.profile,
        enabled_event_names=base.enabled_event_names,
        field_allowlist=base.field_allowlist,
        privacy_ceiling=str(payload.get("privacy_ceiling", base.privacy_ceiling)),
        retain_payloads=retain_payloads,
        retention_seconds=int(payload.get("retention_seconds", base.retention_seconds)),
        max_event_bytes=int(payload.get("max_event_bytes", base.max_event_bytes)),
        max_field_chars=int(payload.get("max_field_chars", base.max_field_chars)),
        max_collection_items=int(payload.get("max_collection_items", base.max_collection_items)),
    )


def _trusted_git_candidates() -> list[Path]:
    return trusted_git_candidates()


def _is_reparse_point(path: Path, info=None) -> bool:
    details = info if info is not None else path.lstat()
    attributes = getattr(details, "st_file_attributes", 0)
    marker = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & marker)


def _database_file_identity(path: Path) -> tuple[int, int]:
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError(f"brain database is not accessible: {path}") from exc
    if info.st_nlink != 1:
        raise ValueError("hard-linked brain databases are not allowed")
    if path.is_symlink() or _is_reparse_point(path, info) or not stat.S_ISREG(info.st_mode):
        raise ValueError("brain database must be an existing unlinked regular file")
    return (int(info.st_dev), int(info.st_ino))


def _reject_linked_path_components(path: Path, *, label: str) -> None:
    selected = canonicalize_system_root_alias(path)
    for candidate in reversed((selected, *selected.parents)):
        try:
            info = candidate.lstat()
        except OSError:
            continue
        if candidate.is_symlink() or _is_reparse_point(candidate, info):
            raise ValueError(f"{label} cannot traverse a link or reparse point")


def resolve_brain_db(config: ConsoleConfig, value: str | Path, must_exist: bool = True) -> Path:
    requested = Path(value).expanduser()
    _reject_linked_path_components(requested, label="brain database path")
    candidate = requested.resolve(strict=must_exist)
    if candidate.suffix.lower() != ".sqlite":
        raise ValueError("brain database must be a .sqlite file")
    brain_root = config.brain_dir.expanduser().resolve()
    try:
        candidate.relative_to(brain_root)
        allowed = True
    except ValueError:
        allowed = False
    if config.default_db and candidate == config.default_db.expanduser().resolve():
        allowed = True
    if not allowed:
        raise ValueError("brain database is outside the configured brain directory")
    if must_exist:
        _database_file_identity(candidate)
    elif candidate.exists():
        _database_file_identity(candidate)
    return candidate


def _row_count(conn: sqlite3.Connection, table: str, project_id: int | None = None) -> int:
    if project_id is None:
        row = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()
    else:
        row = conn.execute(f"SELECT COUNT(*) AS c FROM {table} WHERE project_id = ?", (project_id,)).fetchone()
    return int(row["c"])


_REQUEST_DATABASES = threading.local()


def _begin_request_database_scope() -> None:
    _REQUEST_DATABASES.connections = []


def _close_request_databases() -> None:
    connections = getattr(_REQUEST_DATABASES, "connections", None)
    _REQUEST_DATABASES.connections = None
    if not connections:
        return
    first_error: Exception | None = None
    for conn in reversed(connections):
        try:
            conn.close()
        except Exception as exc:
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise first_error


def _open_db(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path).expanduser()
    if not path.is_absolute():
        path = path.absolute()
    identity = _database_file_identity(path)
    if _database_file_identity(path) != identity:
        raise ValueError("brain database changed identity immediately before connect")
    conn = connect(path)
    try:
        if _database_file_identity(path) != identity:
            raise ValueError("brain database changed identity while it was being opened")
    except Exception:
        conn.close()
        raise
    connections = getattr(_REQUEST_DATABASES, "connections", None)
    if connections is not None:
        connections.append(conn)
    return conn


def _check_health_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise DatabaseCheckTimeout("interactive health verification budget exhausted")


def _health_check_deferred(exc: Exception, deadline: float | None) -> bool:
    if isinstance(exc, DatabaseCheckTimeout):
        return True
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
    return code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) or (
        code == sqlite3.SQLITE_INTERRUPT and deadline is not None and time.monotonic() >= deadline
    )


def _deferred_health_entry(db_path: Path, previous: dict | None = None) -> dict:
    return {
        **(previous or {}),
        "db_path": str(db_path),
        "db_file": db_path.name,
        "project": (previous or {}).get("project", db_path.stem),
        "status": "deferred",
        "scan_state": "deferred",
        "ready": False,
        "integrity": {
            "status": "deferred",
            "operationally_ready": False,
            "sqlite_quick_check": "not_completed",
            "database_verification": "deferred",
        },
        "error": "Health verification deferred: time budget exhausted or database busy. Retry when idle; no health verdict was issued.",
    }


def _open_db_read_only(
    db_path: str | Path, *, deadline: float | None = None
) -> sqlite3.Connection:
    _check_health_deadline(deadline)
    path = Path(db_path).expanduser()
    if not path.is_absolute():
        path = path.absolute()
    identity = _database_file_identity(path)
    if _database_file_identity(path) != identity:
        raise ValueError("brain database changed identity immediately before read-only connect")
    timeout = 5.0 if deadline is None else min(0.05, max(0.0, deadline - time.monotonic()))
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=timeout)
    try:
        if deadline is not None:
            conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        if _database_file_identity(path) != identity:
            raise ValueError("brain database changed identity while it was being opened read-only")
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
    except Exception:
        conn.close()
        raise
    connections = getattr(_REQUEST_DATABASES, "connections", None)
    if connections is not None:
        connections.append(conn)
    return conn


def _lifecycle_confirmation(payload: dict) -> dict:
    return {
        "approved": payload.get("approved") is True,
        "plan_digest": payload.get("plan_digest"),
        "observed_state_digest": payload.get("observed_state_digest"),
        "desired_state_digest": payload.get("desired_state_digest"),
    }


def _plan_lifecycle_operation(request: dict, payload: dict) -> dict:
    plan_action = str(payload.get("plan_action") or "setup")
    if plan_action == "stop":
        return plan_stop_lifecycle(request)
    if plan_action == "remove":
        return plan_remove_lifecycle(request)
    if plan_action == "repair":
        return plan_repair_lifecycle(request)
    return plan_lifecycle(request, dict(payload["desired_state"]))


def _artifact_destination(path: str | Path) -> Path:
    requested = Path(path).expanduser()
    _reject_linked_path_components(requested, label="artifact destination")
    destination = requested.resolve(strict=False)
    current = destination
    while True:
        if current.exists():
            info = current.lstat()
            if current.is_symlink() or _is_reparse_point(current, info):
                raise ValueError("artifact destination cannot traverse a link or reparse point")
            if current == destination and stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
                raise ValueError("artifact destination cannot replace a hard-linked file")
        if current.parent == current:
            break
        current = current.parent
    return destination


def _intent_digest(intent: dict) -> str:
    encoded = json.dumps(
        intent,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    if len(encoded) > 32 * 1024:
        raise ValueError("artifact export intent exceeds its bound")
    return hashlib.sha256(encoded).hexdigest()


def _path_intent(value: str | Path) -> str:
    selected = Path(value).expanduser().resolve(strict=False)
    canonical = os.path.normcase(str(selected))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _optional_path_intent(value: object) -> str | None:
    if value in {None, ""}:
        return None
    return _path_intent(str(value))


def _bundle_export_intent(config: ConsoleConfig, payload: dict) -> dict:
    database = resolve_brain_db(config, payload["db_path"])
    selected_projects = payload.get("projects")
    projects = list(selected_projects) if selected_projects else None
    include = sorted(
        set(
            payload.get("include")
            or ("memories", "checkpoints", "policies")
        )
    )
    return {
        "source_database": _path_intent(database),
        "projects": projects,
        "include": include,
        "redact": bool(payload.get("redact", True)),
    }


def _snapshot_write_intent(
    config: ConsoleConfig,
    action: str,
    payload: dict,
) -> dict:
    intent: dict[str, object] = {"action": action}
    if action in {"create", "encrypt"}:
        intent["source_database"] = _path_intent(
            resolve_brain_db(config, payload["db_path"])
        )
    source_fields = {
        "create": ("key_path", "private_key_path"),
        "encrypt": ("passphrase_path", "private_key_path"),
        "restore": ("path", "passphrase_path", "public_key_path"),
    }
    for name in source_fields.get(action, ()):
        intent[name] = _optional_path_intent(payload.get(name))
    return intent


def _destination_message(
    config: ConsoleConfig,
    operation: str,
    destinations: list[Path],
    intent_digest: str,
    expires_at: int,
    nonce: str,
) -> bytes:
    return json.dumps(
        {
            "confirmation_context": config.destination_confirmation_context,
            "operation": operation,
            "destinations": [str(path) for path in destinations],
            "intent_digest": intent_digest,
            "expires_at": expires_at,
            "nonce": nonce,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _destination_confirmation(
    config: ConsoleConfig,
    operation: str,
    destinations: list[Path],
    intent_digest: str,
    expires_at: int,
    nonce: str,
) -> str:
    message = _destination_message(
        config, operation, destinations, intent_digest, expires_at, nonce
    )
    signature = hmac.digest(config.capability_token.encode("utf-8"), message, "sha256")
    encoded_signature = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return f"{expires_at}.{nonce}.{encoded_signature}"


def _destination_preview(
    config: ConsoleConfig,
    operation: str,
    destinations: list[Path],
    intent: dict,
) -> dict:
    expires_at = int(time.time()) + DESTINATION_CONFIRMATION_TTL_SECONDS
    nonce = secrets.token_urlsafe(18)
    intent_digest = _intent_digest(intent)
    return {
        "operation": operation,
        "destinations": [str(path) for path in destinations],
        "intent_digest": intent_digest,
        "expires_at": expires_at,
        "destination_confirmation": _destination_confirmation(
            config,
            operation,
            destinations,
            intent_digest,
            expires_at,
            nonce,
        ),
    }


def _valid_destination_confirmation(
    config: ConsoleConfig,
    operation: str,
    destinations: list[Path],
    intent: dict,
    confirmation: object,
) -> bool:
    if not isinstance(confirmation, str) or len(confirmation) > 256:
        return False
    try:
        expires_text, nonce, _signature = confirmation.split(".", 2)
        expires_at = int(expires_text)
    except (TypeError, ValueError):
        return False
    if not nonce or len(nonce) > 64:
        return False
    now = int(time.time())
    if expires_at < now or expires_at > now + DESTINATION_CONFIRMATION_TTL_SECONDS:
        return False
    intent_digest = _intent_digest(intent)
    expected = _destination_confirmation(
        config,
        operation,
        destinations,
        intent_digest,
        expires_at,
        nonce,
    )
    if not hmac.compare_digest(confirmation, expected):
        return False
    return config.destination_confirmation_ledger.consume(
        confirmation,
        expires_at=expires_at,
        now=now,
    )


def _authorize_artifact_destinations(
    config: ConsoleConfig,
    operation: str,
    paths: list[str | Path],
    intent: dict,
    confirmation: object,
) -> list[Path]:
    destinations = [_artifact_destination(path) for path in paths]
    safe_root = config.brain_dir.expanduser().resolve()
    safe = True
    for destination in destinations:
        try:
            destination.relative_to(safe_root)
        except ValueError:
            safe = False
            break
    if safe or _valid_destination_confirmation(
        config, operation, destinations, intent, confirmation
    ):
        return destinations
    raise DestinationConfirmationRequired(
        _destination_preview(config, operation, destinations, intent)
    )


_PRIVATE_LIFECYCLE_FIELDS = {
    "backup_path",
    "brain_dir",
    "db_path",
    "receipt_path",
    "root",
    "sessions_root",
}


def _public_lifecycle_payload(value):
    """Remove local filesystem coordinates from browser lifecycle responses."""

    if isinstance(value, dict):
        return {
            key: _public_lifecycle_payload(item)
            for key, item in value.items()
            if key not in _PRIVATE_LIFECYCLE_FIELDS
        }
    if isinstance(value, list):
        return [_public_lifecycle_payload(item) for item in value]
    return value


def _project_root(conn: sqlite3.Connection, project: str) -> Path:
    row = conn.execute(
        "SELECT root_path FROM projects WHERE name = ?", (str(project).strip(),)
    ).fetchone()
    if not row or not row["root_path"]:
        raise ValueError("temporal truth mutation requires a canonical project root")
    return Path(str(row["root_path"])).expanduser().resolve()


def _readonly_projects_list(conn: sqlite3.Connection) -> dict:
    rows = [
        dict(row)
        for row in conn.execute(
            """
            SELECT p.id, p.name, p.root_path, p.repository_identity,
                   p.checkout_identity, p.created_at,
                   COALESCE(s.sources, 0) AS sources,
                   COALESCE(m.memories, 0) AS memories
            FROM projects p
            LEFT JOIN (
                SELECT project_id, COUNT(*) AS sources
                FROM sources
                GROUP BY project_id
            ) s ON s.project_id = p.id
            LEFT JOIN (
                SELECT project_id, COUNT(*) AS memories
                FROM memories
                GROUP BY project_id
            ) m ON m.project_id = p.id
            ORDER BY p.name
            """
        )
    ]
    return {"status": "ok", "projects": rows}


def _readonly_project_health(
    conn: sqlite3.Connection,
    project: dict,
    inspection,
    *,
    database: Path,
    verify_database: bool = True,
    expected_database_signature=None,
    deadline: float | None = None,
) -> dict:
    project_id = int(project["id"])
    root_path = project.get("root_path")
    canonical_binding = project_binding_status(
        conn, project["name"], repository_inspection=inspection, initialize_schema=False,
    )
    binding = {key: canonical_binding[key] for key in (
        "state", "ready", "repository_match", "checkout_match", "root_match",
    )}
    binding_state = binding["state"]
    duplicate_root_count = 0
    if root_path:
        root_key = canonical_root_key(root_path)
        duplicate_root_count = sum(
            1
            for row in conn.execute(
                "SELECT root_path FROM projects WHERE id != ?", (project_id,)
            )
            if row["root_path"] and canonical_root_key(row["root_path"]) == root_key
        )
    schema_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    fts_enabled = bool(
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'memory_fts'"
        ).fetchone()
    )
    sources = int(project.get("sources") or 0)
    memories = int(project.get("memories") or 0)
    entities = int(
        conn.execute(
            "SELECT COUNT(*) AS c FROM entities WHERE project_id = ?", (project_id,)
        ).fetchone()["c"]
    )
    # Finish independent metadata checks before the potentially expensive check.
    quick_check = "not_completed"
    database_verification_evidence = {
        "source": "deferred", "cacheable": False, "age_seconds": 0,
        "cache_seconds": 0, "duration_ms": 0,
    }
    deferred = not verify_database
    if verify_database:
        try:
            quick_check, database_verification_evidence = _verified_quick_check(
                conn, database, force_check=False,
                expected_signature=expected_database_signature, deadline=deadline,
            )
        except Exception as exc:
            if not _health_check_deferred(exc, deadline):
                raise
            deferred = True
    reasons = []
    if schema_version != SCHEMA_VERSION:
        reasons.append("schema_mismatch")
    if not binding["ready"]:
        reasons.append(binding_state)
    if duplicate_root_count:
        reasons.append("duplicate_root")
    if not fts_enabled:
        reasons.append("search_index_missing")
    if not (sources or memories):
        reasons.append("no_indexed_content")
    if not deferred and quick_check != "ok":
        reasons.append("database_integrity_failed")
    known_attention = bool(reasons)
    if deferred:
        reasons.append("database_verification_deferred")
    operationally_ready = bool(
        not deferred and quick_check == "ok"
        and schema_version == SCHEMA_VERSION
        and binding["ready"]
        and duplicate_root_count == 0
    )
    database_ready = bool(fts_enabled and (sources > 0 or memories > 0))
    integrity = {
        "status": "attention_required" if known_attention else "deferred" if deferred else "ok",
        "operationally_ready": operationally_ready,
        "schema_version": schema_version,
        "schema_current": schema_version == SCHEMA_VERSION,
        "sqlite_quick_check": quick_check,
        "database_verification": (
            "deferred" if deferred else "verified" if quick_check == "ok" else "failed"
        ),
        "database_verification_evidence": database_verification_evidence,
        "binding": binding,
        "repository_state": {
            "is_git_repo": bool(inspection.is_git_repo),
            "head": inspection.head,
            "dirty_files": inspection.dirty_files,
        },
        "duplicate_root_count": duplicate_root_count,
    }
    return {
        "status": "deferred" if deferred else "ok",
        "health_reasons": reasons,
        "project": project["name"],
        "ready": bool(database_ready and operationally_ready),
        "database_ready": database_ready,
        "continuation_ready": False,
        "operational_state": "ready" if operationally_ready else "operationally_not_ready",
        "operational_reasons": [] if operationally_ready else ["project_integrity"],
        "integrity": integrity,
        "sources": sources,
        "memories": memories,
        "entities": entities,
        "freshness": {"mode": "summary", "fresh": None, "changed": None, "missing": None},
        "suggested_next_command": f"rta-brain context-pack \"<task>\" --project {project['name']}",
    }


def scan_brain_registry(brain_dir: Path, *, deadline: float | None = None) -> list[dict]:
    """Discover project identities and cheap counts without repository inspection."""
    brain_dir = brain_dir.expanduser().resolve()
    if deadline is None:
        deadline = time.monotonic() + HEALTH_SCAN_BUDGET_SECONDS
    if not brain_dir.exists():
        return []
    entries: list[dict] = []
    for db_path in sorted(brain_dir.glob("*.sqlite")):
        conn = None
        try:
            if db_path.is_symlink() or db_path.stat().st_nlink > 1:
                continue
            conn = _open_db_read_only(db_path, deadline=deadline)
            payload = _readonly_projects_list(conn)
            for project in payload["projects"]:
                root_path = project.get("root_path")
                entries.append(
                    {
                        "status": "ok",
                        "scan_state": "checking",
                        "db_path": str(db_path),
                        "db_file": db_path.name,
                        "project": project["name"],
                        "root_path": root_path,
                        "repository_identity": project.get("repository_identity"),
                        "canonical_root": canonical_root(root_path) if root_path else None,
                        "created_at": project.get("created_at"),
                        "ready": None,
                        "integrity": {"status": "checking", "operationally_ready": False},
                        "sources": int(project.get("sources") or 0),
                        "memories": int(project.get("memories") or 0),
                        "freshness": {"mode": "summary", "state": "not_checked"},
                        "suggested_next_command": None,
                    }
                )
        except Exception as exc:
            if _health_check_deferred(exc, deadline):
                entries.append(_deferred_health_entry(db_path))
                continue
            entries.append(
                {
                    "status": "error",
                    "scan_state": "error",
                    "db_path": str(db_path),
                    "db_file": db_path.name,
                    "project": db_path.stem,
                    "ready": False,
                    "error": f"{exc.__class__.__name__}: {exc}",
                }
            )
        finally:
            if conn is not None:
                conn.close()
    roots_by_project: dict[str, dict[str, str]] = {}
    projects_by_root: dict[str, list[dict]] = {}
    for entry in entries:
        if entry.get("status") != "ok" or not entry.get("canonical_root"):
            continue
        root = str(entry["canonical_root"])
        roots_by_project.setdefault(str(entry["project"]).casefold(), {})[canonical_root_key(root)] = root
        projects_by_root.setdefault(canonical_root_key(root), []).append(entry)
    for entry in entries:
        roots = roots_by_project.get(str(entry.get("project", "")).casefold(), {})
        entry["root_conflict"] = len(roots) > 1
        if entry["root_conflict"]:
            entry["root_conflict_roots"] = sorted(roots.values())
        owners = projects_by_root.get(canonical_root_key(entry["canonical_root"]), []) if entry.get("canonical_root") else []
        entry["root_duplicate"] = len(owners) > 1
    return entries

def scan_brain_databases(
    brain_dir: Path,
    *,
    database: Path | None = None,
    project: str | None = None,
    preferred_database: Path | None = None,
    preferred_project: str | None = None,
) -> list[dict]:
    brain_dir = brain_dir.expanduser().resolve()
    if not brain_dir.exists():
        return []
    requested_project = project
    deadline = time.monotonic() + HEALTH_SCAN_BUDGET_SECONDS
    if database is not None:
        selected_database = database.expanduser().resolve(strict=True)
        try:
            selected_database.relative_to(brain_dir)
        except ValueError as exc:
            raise ValueError("brain database is outside the configured brain directory") from exc
        database_paths = [selected_database]
    else:
        database_paths = sorted(brain_dir.glob("*.sqlite"))
    if preferred_database is not None:
        preferred_database = preferred_database.expanduser().resolve()
        database_paths.sort(key=lambda path: path != preferred_database)
    # Discover identities first so a deferred deep check does not hide other banks.
    registry = scan_brain_registry(brain_dir, deadline=deadline)
    registry_complete = all(item["status"] == "ok" for item in registry)
    registry_by_identity = {
        (canonical_root_key(item["db_path"]), str(item["project"])): item
        for item in registry
    }
    entries: list[dict] = []
    repository_inspections = {}
    for database_index, db_path in enumerate(database_paths):
        conn = None
        # Give each remaining bank a turn; unused time carries forward, not retries.
        now = time.monotonic()
        bank_deadline = min(
            deadline, now + max(0.0, deadline - now) / (len(database_paths) - database_index)
        )
        try:
            if db_path.is_symlink() or db_path.stat().st_nlink > 1:
                continue
            database_identity = _database_file_identity(db_path)
            for scan_attempt in range(2):
                _check_health_deadline(bank_deadline)
                expected_database_signature = _database_stat_signature(db_path)
                conn = _open_db_read_only(db_path, deadline=bank_deadline)
                payload = _readonly_projects_list(conn)
                database_entries = []
                project_rows = payload["projects"]
                if db_path == preferred_database and preferred_project is not None:
                    project_rows = sorted(project_rows, key=lambda row: row["name"] != preferred_project)
                for project_row in project_rows:
                    if requested_project is not None and project_row["name"] != requested_project:
                        continue
                    _check_health_deadline(bank_deadline)
                    root_path = project_row.get("root_path")
                    root_key = canonical_root_key(root_path) if root_path else ""
                    inspection = repository_inspections.get(root_key)
                    if inspection is None:
                        inspection = inspect_repository(root_path)
                        repository_inspections[root_key] = inspection
                    _check_health_deadline(bank_deadline)
                    health = _readonly_project_health(
                        conn,
                        project_row,
                        inspection,
                        database=db_path,
                        verify_database=True,
                        expected_database_signature=expected_database_signature,
                        deadline=bank_deadline,
                    )
                    git = inspection.state()
                    integrity = health["integrity"]
                    database_entries.append(
                        {
                            "status": health["status"],
                            "scan_state": "deferred" if health["status"] == "deferred" else "ready",
                            "db_path": str(db_path),
                            "db_file": db_path.name,
                            "project": project_row["name"],
                            "root_path": project_row.get("root_path"),
                            "repository_identity": project_row.get("repository_identity"),
                            "canonical_root": canonical_root(project_row["root_path"]) if project_row.get("root_path") else None,
                            "git": git,
                            "created_at": project_row.get("created_at"),
                            "ready": bool(health["ready"] and integrity["operationally_ready"]),
                            "integrity": integrity,
                            "health_reasons": health["health_reasons"],
                            "sources": int(health["sources"]),
                            "memories": int(health["memories"]),
                            "entities": int(health["entities"]),
                            "freshness": health["freshness"],
                            "suggested_next_command": health["suggested_next_command"],
                        }
                    )
                    if health["status"] == "deferred":
                        checked_names = {item["project"] for item in database_entries}
                        database_entries.extend(
                            _deferred_health_entry(db_path, item)
                            for item in registry
                            if canonical_root_key(item["db_path"]) == canonical_root_key(db_path)
                            and item["project"] not in checked_names
                            and (requested_project is None or item["project"] == requested_project)
                        )
                        break
                database_changed = (
                    _database_stat_signature(db_path) != expected_database_signature
                    or any(
                        item["integrity"]["sqlite_quick_check"]
                        == "database_changed_during_check"
                        for item in database_entries
                    )
                )
                if _database_file_identity(db_path) != database_identity:
                    raise ValueError("database changed identity during registry scan")
                if not any(item["status"] == "deferred" for item in database_entries):
                    _check_health_deadline(bank_deadline)
                if not database_changed:
                    entries.extend(database_entries)
                    break
                conn.close()
                conn = None
                if scan_attempt == 1:
                    raise ValueError("database changed during registry scan")
        except Exception as exc:
            if _health_check_deferred(exc, bank_deadline):
                known = [
                    item for item in registry
                    if canonical_root_key(item["db_path"]) == canonical_root_key(db_path)
                    and (requested_project is None or item["project"] == requested_project)
                ]
                if known:
                    entries.extend(_deferred_health_entry(db_path, item) for item in known)
                elif requested_project is None or not registry_complete:
                    previous = {"project": requested_project} if requested_project else None
                    entries.append(_deferred_health_entry(db_path, previous))
                continue
            entries.append(
                {
                    "status": "error",
                    "scan_state": "error",
                    "db_path": str(db_path),
                    "db_file": db_path.name,
                    "project": db_path.stem,
                    "error": f"{exc.__class__.__name__}: {exc}",
                }
            )
        finally:
            if conn is not None:
                conn.close()
    for entry in entries:
        registry_entry = registry_by_identity.get(
            (canonical_root_key(entry["db_path"]), str(entry["project"]))
        )
        entry["root_conflict"] = bool(registry_entry and registry_entry.get("root_conflict"))
        entry["root_duplicate"] = bool(registry_entry and registry_entry.get("root_duplicate"))
        if entry["root_conflict"]:
            entry["root_conflict_roots"] = registry_entry["root_conflict_roots"]
        entry["registry_complete"] = registry_complete
        ownership_verified = bool(
            registry_complete and registry_entry
            and registry_entry.get("canonical_root") == entry.get("canonical_root")
        )
        entry["ready"] = bool(
            entry.get("ready") and ownership_verified
            and not entry["root_conflict"] and not entry["root_duplicate"]
        )
        if not ownership_verified and entry.get("status") == "ok":
            entry["status"] = "deferred"
            entry["scan_state"] = "deferred"
            entry["integrity"]["status"] = "deferred"
            entry["integrity"]["operationally_ready"] = False
            entry["error"] = "Health verification deferred: project ownership registry is incomplete or changed. Retry when idle."
    return entries


def read_memories(
    db_path: str | Path,
    project: str,
    query: str = "",
    memory_type: str = "",
    pramana: str = "",
    status: str = "",
    limit: int = 100,
) -> dict:
    conn = _open_db(db_path)
    try:
        init_schema(conn)
        row = conn.execute("SELECT id FROM projects WHERE name = ?", (project,)).fetchone()
        if not row:
            return {"status": "ok", "project": project, "memories": []}
        clauses = ["m.project_id = ?"]
        params: list = [int(row["id"])]
        if query:
            clauses.append("LOWER(m.text) LIKE ?")
            params.append(f"%{query.lower()}%")
        if memory_type:
            clauses.append("m.type = ?")
            params.append(memory_type)
        if pramana:
            clauses.append("m.pramana = ?")
            params.append(pramana)
        if status:
            clauses.append("m.status = ?")
            params.append(status)
        params.append(max(1, min(int(limit), 500)))
        rows = []
        for item in conn.execute(
                f"""
                SELECT m.id, m.type, m.pramana, m.text, m.confidence, m.priority, m.status,
                       m.created_at, m.updated_at,
                       mp.source_path AS provenance_source_path,
                       mp.source_hash AS provenance_source_hash,
                       mp.command AS provenance_command,
                       mp.timestamp AS provenance_timestamp,
                       mp.verification_status AS provenance_verification_status,
                       mp.metadata_json AS provenance_metadata_json
                FROM memories m
                LEFT JOIN memory_provenance mp ON mp.memory_id = m.id
                WHERE {" AND ".join(clauses)}
                ORDER BY m.status = 'pinned' DESC, m.priority DESC, m.updated_at DESC, m.id DESC
                LIMIT ?
                """,
                params,
            ):
            memory = dict(item)
            attach_memory_provenance(memory)
            rows.append(memory)
        return {"status": "ok", "project": project, "memories": rows}
    finally:
        conn.close()


def _relative_source_path(value: str) -> str:
    normalized = str(value or "").replace("\\", "/").strip("/")
    parts = [part for part in normalized.split("/") if part and part != "."]
    if any(part == ".." for part in parts):
        raise ValueError("file tree requires a relative path that cannot traverse outside the project")
    return "/".join(parts)


def read_file_tree(
    db_path: str | Path,
    project: str,
    prefix: str = "",
    query: str = "",
    limit: int = MAX_TREE_ITEMS,
) -> dict:
    conn = _open_db(db_path)
    try:
        init_schema(conn)
        row = conn.execute("SELECT id FROM projects WHERE name = ?", (project,)).fetchone()
        if not row:
            return {"status": "ok", "project": project, "prefix": "", "entries": [], "total_files": 0, "truncated": False}
        project_id = int(row["id"])
        safe_prefix = _relative_source_path(prefix)
        normalized_query = str(query or "").strip().lower()
        item_limit = max(1, min(int(limit), MAX_TREE_ITEMS))
        total_files = int(conn.execute(
            "SELECT COUNT(*) AS count FROM sources WHERE project_id = ? AND kind = 'file'",
            (project_id,),
        ).fetchone()["count"])
        if normalized_query:
            escaped_query = normalized_query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            matched_files = int(conn.execute(
                """
                SELECT COUNT(*) AS count
                FROM sources
                WHERE project_id = ? AND kind = 'file' AND LOWER(title) LIKE ? ESCAPE '\\'
                """,
                (project_id, f"%{escaped_query}%"),
            ).fetchone()["count"])
            rows = conn.execute(
                """
                SELECT title, metadata_json, updated_at
                FROM sources
                WHERE project_id = ? AND kind = 'file' AND LOWER(title) LIKE ? ESCAPE '\\'
                ORDER BY LOWER(title), title
                LIMIT ?
                """,
                (project_id, f"%{escaped_query}%", item_limit + 1),
            ).fetchall()
            matches = []
            for source in rows[:item_limit]:
                relative_path = _relative_source_path(source["title"])
                try:
                    metadata = json.loads(source["metadata_json"] or "{}")
                except json.JSONDecodeError:
                    metadata = {}
                matches.append(
                    {
                        "kind": "file",
                        "name": relative_path.rsplit("/", 1)[-1],
                        "relative_path": relative_path,
                        "size": int(metadata.get("size") or 0),
                        "updated_at": source["updated_at"],
                    }
                )
            return {
                "status": "ok",
                "project": project,
                "prefix": safe_prefix,
                "query": normalized_query,
                "entries": matches,
                "total_files": total_files,
                "matched_files": matched_files,
                "truncated": matched_files > item_limit,
            }

        prefix_marker = f"{safe_prefix}/" if safe_prefix else ""
        escaped_prefix = prefix_marker.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_pattern = f"{escaped_prefix}%"
        remainder_start = len(prefix_marker) + 1
        descendants = int(conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM sources
            WHERE project_id = ? AND kind = 'file' AND title LIKE ? ESCAPE '\\'
            """,
            (project_id, like_pattern),
        ).fetchone()["count"])
        directory_rows = conn.execute(
            """
            SELECT substr(remainder, 1, instr(remainder, '/') - 1) AS name, COUNT(*) AS count
            FROM (
                SELECT substr(title, ?) AS remainder
                FROM sources
                WHERE project_id = ? AND kind = 'file' AND title LIKE ? ESCAPE '\\'
            )
            WHERE instr(remainder, '/') > 0
            GROUP BY name
            ORDER BY LOWER(name), name
            LIMIT ?
            """,
            (remainder_start, project_id, like_pattern, item_limit + 1),
        ).fetchall()
        directories = [
            {
                "kind": "directory",
                "name": str(source["name"]),
                "relative_path": f"{prefix_marker}{source['name']}" if prefix_marker else str(source["name"]),
                "count": int(source["count"]),
            }
            for source in directory_rows
        ]
        remaining_limit = max(0, item_limit + 1 - len(directories))
        file_rows = conn.execute(
            """
            SELECT title, metadata_json, updated_at
            FROM sources
            WHERE project_id = ? AND kind = 'file' AND title LIKE ? ESCAPE '\\'
              AND instr(substr(title, ?), '/') = 0
            ORDER BY LOWER(title), title
            LIMIT ?
            """,
            (project_id, like_pattern, remainder_start, remaining_limit),
        ).fetchall()
        files = []
        for source in file_rows:
            relative_path = _relative_source_path(source["title"])
            remainder = relative_path[len(prefix_marker):]
            try:
                metadata = json.loads(source["metadata_json"] or "{}")
            except json.JSONDecodeError:
                metadata = {}
            files.append(
                {
                    "kind": "file",
                    "name": remainder,
                    "relative_path": relative_path,
                    "size": int(metadata.get("size") or 0),
                    "updated_at": source["updated_at"],
                }
            )
        entries = [*directories, *files]
        return {
            "status": "ok",
            "project": project,
            "prefix": safe_prefix,
            "entries": entries[:item_limit],
            "total_files": total_files,
            "descendant_files": descendants,
            "truncated": len(entries) > item_limit,
        }
    finally:
        conn.close()


def read_file_preview(db_path: str | Path, project: str, relative_path: str) -> dict:
    conn = _open_db(db_path)
    try:
        init_schema(conn)
        safe_path = _relative_source_path(relative_path)
        row = conn.execute(
            """
            SELECT s.id, s.title, s.hash, s.metadata_json, s.updated_at
            FROM sources s
            JOIN projects p ON p.id = s.project_id
            WHERE p.name = ? AND s.kind = 'file' AND s.title = ?
            """,
            (project, safe_path),
        ).fetchone()
        if not row:
            return {"status": "ok", "project": project, "file": None}
        chunks = conn.execute(
            "SELECT text FROM chunks WHERE source_id = ? ORDER BY ordinal",
            (int(row["id"]),),
        ).fetchall()
        content = "\n\n".join(str(item["text"]) for item in chunks)
        try:
            metadata = json.loads(row["metadata_json"] or "{}")
        except json.JSONDecodeError:
            metadata = {}
        return {
            "status": "ok",
            "project": project,
            "file": {
                "relative_path": safe_path,
                "name": safe_path.rsplit("/", 1)[-1],
                "size": int(metadata.get("size") or 0),
                "sha256": row["hash"],
                "updated_at": row["updated_at"],
                "content": content[:MAX_FILE_PREVIEW_CHARS],
                "preview_truncated": len(content) > MAX_FILE_PREVIEW_CHARS,
            },
        }
    finally:
        conn.close()


def publish_readiness(tool_root: Path) -> dict:
    tool_root = tool_root.resolve()
    required_files = [
        "README.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "GITHUB_PUBLISH_CHECKLIST.md",
        "pyproject.toml",
        "package-lock.json",
        ".github/workflows/ci.yml",
        ".gitignore",
    ]
    checks = [{"name": name, "ok": (tool_root / name).exists()} for name in required_files]
    license_exists = any((tool_root / name).exists() for name in ("LICENSE", "LICENSE.md", "COPYING"))
    checks.append({"name": "LICENSE", "ok": license_exists, "note": "MIT license present." if license_exists else "Choose and add a real license before public release."})

    git_ok = False
    git_clean = False
    git_note = "Not initialized as a git repository."
    try:
        git_executable = next((str(path) for path in trusted_git_candidates()), None)
        if not git_executable:
            raise FileNotFoundError("Git was not found in a trusted installation directory")
        result = subprocess.run(
            [git_executable, "-C", str(tool_root), "rev-parse", "--is-inside-work-tree"],
            text=True,
            capture_output=True,
            timeout=5,
        )
        git_ok = result.returncode == 0 and result.stdout.strip() == "true"
        if git_ok:
            status = subprocess.run([git_executable, "-C", str(tool_root), "status", "--short"], text=True, capture_output=True, timeout=5)
            git_clean = status.returncode == 0 and not status.stdout.strip()
            git_note = "Repository detected."
    except Exception as exc:
        git_note = f"Git check failed: {exc}"

    checks.append({"name": "git repository", "ok": git_ok, "note": git_note})
    checks.append(
        {
            "name": "clean working tree",
            "ok": git_ok and git_clean,
            "note": "All release files are committed." if git_clean else "Commit or intentionally remove outstanding changes before publishing.",
        }
    )
    checks.extend(_release_surface_checks(tool_root))
    ready_count = sum(1 for item in checks if item["ok"])
    return {
        "status": "ok",
        "tool_root": str(tool_root),
        "source_checkout": git_ok,
        "ready": ready_count == len(checks),
        "checks": checks,
        "commands": [
            "npm audit --audit-level=high",
            "npm run build",
            "npm run build:launch",
            "python scripts/privacy_scan.py",
            "python -m pytest -q",
            "python -m compileall -q rta_brain tests scripts",
            "pip install -e . --dry-run --no-deps",
            "git init",
            "git status --short",
            "git add -- <reviewed release files only>",
            "git commit -m \"feat: launch rta-smriti brain\"",
        ],
    }


def _release_surface_checks(tool_root: Path) -> list[dict[str, object]]:
    """Validate release identity and upgrade evidence across public surfaces."""

    def check(name: str, ok: bool, note: str) -> dict[str, object]:
        return {"name": name, "ok": bool(ok), "note": note}

    def authoritative_version(text: str, pattern: str) -> str | None:
        matches = re.findall(pattern, text, flags=re.IGNORECASE | re.MULTILINE)
        return matches[0] if len(matches) == 1 else None

    try:
        pyproject = tomllib.loads(
            (tool_root / "pyproject.toml").read_text(encoding="utf-8")
        )
        python_version = str(pyproject["project"]["version"])
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError):
        return [
            check(
                "release metadata",
                False,
                "pyproject.toml must contain a valid project version.",
            )
        ]

    match = re.fullmatch(r"(\d+\.\d+\.\d+)a(\d+)", python_version)
    if match is None:
        return [
            check(
                "release metadata",
                False,
                "Alpha releases must use a PEP 440 version such as 1.1.0a1.",
            )
        ]
    alpha_number = int(match.group(2))
    display_version = (
        f"{match.group(1)}-alpha"
        if alpha_number == 1
        else f"{match.group(1)}-alpha.{alpha_number}"
    )
    tag = f"v{display_version}"
    release_note_path = tool_root / "docs" / f"RELEASE_NOTES_{tag}.md"

    def json_version(path: Path, *, root_package: bool = False) -> str | None:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if root_package:
                return str(payload["packages"][""]["version"])
            return str(payload["version"])
        except (OSError, KeyError, TypeError, json.JSONDecodeError):
            return None

    package_version = json_version(tool_root / "package.json")
    lock_version = json_version(tool_root / "package-lock.json")
    lock_root_version = json_version(
        tool_root / "package-lock.json", root_package=True
    )
    readme = _read_bounded_text(tool_root / "README.md")
    launch_site = _read_bounded_text(tool_root / "launch-site" / "src" / "main.jsx")
    readme_current = authoritative_version(
        readme,
        r"^\s*(?:\*\*|\[)?Current release:\s*"
        r"(v\d+\.\d+\.\d+-alpha(?:\.\d+)?)\b",
    )
    launch_site_current = authoritative_version(
        launch_site,
        r"^\s*const\s+releaseUrl\s*=\s*[^\r\n;]*?/releases/tag/"
        r"(v\d+\.\d+\.\d+-alpha(?:\.\d+)?)\b",
    )
    release_note = _read_bounded_text(release_note_path)
    upgrade_smoke = _read_bounded_text(
        tool_root / "scripts" / "build_installed_smoke.py"
    )
    baseline_match = re.search(
        r"Previous public release:\s*(v\d+\.\d+\.\d+-alpha(?:\.\d+)?)",
        release_note,
    )
    expected_baseline = baseline_match.group(1) if baseline_match else None

    return [
        check(
            "package release version",
            package_version == display_version,
            "package.json must match pyproject.toml.",
        ),
        check(
            "lockfile release version",
            lock_version == display_version and lock_root_version == display_version,
            "package-lock.json root versions must match pyproject.toml.",
        ),
        check(
            f"release note for {display_version}",
            bool(release_note),
            "A version-specific public release note is required.",
        ),
        check(
            "README release version",
            readme_current == tag,
            "README.md must declare exactly one matching 'Current release' value.",
        ),
        check(
            "launch-site release version",
            launch_site_current == tag,
            "The launch site must declare exactly one matching releaseUrl tag.",
        ),
        check(
            "installed-upgrade baseline",
            bool(expected_baseline)
            and f'BASELINE_REF = "{expected_baseline}"' in upgrade_smoke
            and expected_baseline != tag,
            "Release notes and installed-upgrade smoke must agree on the prior public release.",
        ),
    ]


def _read_bounded_text(path: Path, max_bytes: int = 8 * 1024 * 1024) -> str:
    try:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return ""
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def checkpoint_status_snapshot(conn: sqlite3.Connection, db_path: Path, project: str) -> dict:
    """Return checkpoint and lifecycle state without a repository integrity walk."""
    checkpoint = latest_checkpoint(conn, project)
    lifecycle = continuity_status(db_path, project, include_binding_diagnostics=False)
    reasons: list[str] = ["project_integrity_not_checked"]
    if checkpoint is None:
        reasons.append("no_structured_checkpoint")
    elif checkpoint.get("source") == "continuity-daemon":
        project_row = conn.execute("SELECT id FROM projects WHERE name = ?", (project,)).fetchone()
        truncated = (
            conn.execute(
                "SELECT 1 FROM session_events WHERE project_id = ? AND event_type = 'history_truncated' LIMIT 1",
                (int(project_row["id"]),),
            ).fetchone()
            if project_row else None
        )
        if truncated:
            reasons.append("continuity_history_truncated")
    if lifecycle.get("state") != "running":
        reasons.append("continuity_not_running")
    if int(lifecycle.get("sessions_pending") or 0) > 0:
        reasons.append("continuity_capture_backlog")
    if lifecycle.get("has_error") or lifecycle.get("last_error") or int(lifecycle.get("consecutive_errors") or 0) > 0:
        reasons.append("continuity_capture_errors")
    return {
        "status": "ok",
        "project": project,
        "database_healthy": None,
        "continuation_ready": None,
        "operational_state": "integrity_not_checked",
        "reasons": reasons,
        "latest_checkpoint": checkpoint,
        "event_count": None,
        "work_state_conflicts": None,
        "integrity": {"status": "not_checked", "operationally_ready": None},
        "temporal_truth": {"status": "not_checked"},
        "continuity": lifecycle,
    }


def dashboard_bootstrap_snapshot(config: ConsoleConfig) -> dict:
    """Return the first meaningful dashboard payload without deep project checks."""
    return {
        "status": "ok",
        "brain_dir": str(config.brain_dir.expanduser().resolve()),
        "default_db": str(config.default_db) if config.default_db else None,
        "default_project": config.default_project,
        "shell": runtime_shell(),
        "cli_command": shell_cli_command(config.tool_root),
        "projects": scan_brain_registry(config.brain_dir),
        "project_scan_state": "checking",
        "federation_mutations_enabled": bool(
            config.federation_identity_root and config.federation_passphrase_file
        ),
        "publish": None,
    }

def dashboard_snapshot(config: ConsoleConfig) -> dict:
    projects = scan_brain_databases(config.brain_dir)
    return {
        "status": "ok",
        "brain_dir": str(config.brain_dir.expanduser().resolve()),
        "default_db": str(config.default_db) if config.default_db else None,
        "default_project": config.default_project,
        "shell": runtime_shell(),
        "cli_command": shell_cli_command(config.tool_root),
        "projects": projects,
        "project_scan_state": "ready" if all(item.get("ready") for item in projects) else "partial",
        "federation_mutations_enabled": bool(
            config.federation_identity_root and config.federation_passphrase_file
        ),
        "publish": publish_readiness(config.tool_root),
    }


def read_federation_inventory(
    db_path: str | Path,
    project: str,
    *,
    actor_peer_id: str | None = None,
) -> dict:
    """Read path-free federation state for the local operator console."""

    conn = _open_db(db_path)
    try:
        row = conn.execute(
            "SELECT id FROM projects WHERE name = ?", (project,)
        ).fetchone()
        if row is None:
            raise ValueError(f"unknown project: {project}")
        payload = federation_inventory(
            conn,
            project_id=int(row["id"]),
            actor_peer_id=actor_peer_id,
        )
        payload["managed_sync"] = federation_sync_status(Path(db_path), project)
        return payload
    finally:
        conn.close()


def run_federation_console_action(
    config: ConsoleConfig,
    db_path: str | Path,
    project: str,
    request: dict,
) -> dict:
    """Run one preview-bound federation action using startup-scoped credentials."""

    identity_root = config.federation_identity_root
    passphrase_file = config.federation_passphrase_file
    if identity_root is None or passphrase_file is None:
        raise PermissionError(
            "federation mutations require an explicit console startup identity"
        )
    if not is_safe_regular_file(passphrase_file):
        raise PermissionError("configured federation passphrase file is unavailable")
    passphrase = read_secret(
        passphrase_file, label="federation identity passphrase"
    ).encode("utf-8")
    identity = load_identity(identity_root, passphrase=passphrase)
    action = str(request.get("action") or "").strip().casefold()
    operation = str(request.get("operation") or "").strip().casefold()
    conn = _open_db(db_path)
    try:
        row = conn.execute(
            "SELECT id FROM projects WHERE name = ?", (project,)
        ).fetchone()
        if row is None:
            raise ValueError(f"unknown project: {project}")
        project_id = int(row["id"])
        if action == "sync-plan":
            return preview_federation_sync_daemon_operation(
                db_path, project, action=operation
            )
        if action == "sync-apply":
            return apply_federation_sync_daemon_operation(
                db_path,
                project,
                action=operation,
                confirmation_digest=str(request.get("confirmation_digest") or ""),
            )
        parameters = request.get("parameters")
        if not isinstance(parameters, dict):
            raise ValueError("federation parameters must be an object")
        if action == "plan":
            return preview_federation_operation(
                conn,
                project_id=project_id,
                action=operation,
                actor_peer_id=identity.identity_id,
                parameters=parameters,
            )
        if action != "apply":
            raise ValueError(
                "federation console action must be plan, apply, sync-plan, or sync-apply"
            )
        public_peer = None
        encoded_manifest = request.get("peer_manifest")
        if encoded_manifest is not None:
            if not isinstance(encoded_manifest, str) or len(encoded_manifest) > 64 * 1024:
                raise ValueError("federation peer manifest is invalid")
            public_peer = import_public_identity(encoded_manifest.encode("ascii"))
        return apply_federation_operation(
            conn,
            project_id=project_id,
            action=operation,
            actor=identity,
            parameters=parameters,
            confirmation_digest=str(request.get("confirmation_digest") or ""),
            public_peer=public_peer,
        )
    finally:
        conn.close()


def _read_body(handler: BaseHTTPRequestHandler) -> dict:
    length = int(handler.headers.get("Content-Length") or 0)
    if length <= 0:
        return {}
    if length > MAX_REQUEST_BYTES:
        raise ValueError("request body exceeds the 1 MB limit")
    raw = handler.rfile.read(length).decode("utf-8")
    payload = json.loads(raw) if raw.strip() else {}
    if not isinstance(payload, dict):
        raise ValueError("JSON request body must be an object")
    return payload


def _query(handler: BaseHTTPRequestHandler) -> dict[str, str]:
    parsed = urlparse(handler.path)
    values = parse_qs(parsed.query)
    return {key: value[-1] for key, value in values.items() if value}


def resolve_static_asset(static_dir: Path, requested_path: str) -> Path | None:
    static_root = static_dir.resolve()
    asset = "index.html" if requested_path in ("", "/") else requested_path.lstrip("/")
    candidate = (static_root / asset).resolve()
    try:
        candidate.relative_to(static_root)
    except ValueError:
        return None
    return candidate


def is_local_origin(handler: BaseHTTPRequestHandler) -> bool:
    origin = handler.headers.get("Origin") or handler.headers.get("Referer")
    if not origin:
        return True
    expected = f"http://{handler.headers.get('Host') or ''}"
    if origin.startswith("http://") or origin.startswith("https://"):
        parsed = urlparse(origin)
        return f"{parsed.scheme}://{parsed.netloc}" == expected
    return origin.startswith(expected + "/")


def is_local_request(handler: BaseHTTPRequestHandler) -> bool:
    hostname = urlparse(f"//{handler.headers.get('Host') or ''}").hostname
    if hostname not in {"127.0.0.1", "localhost", "::1"}:
        return False
    client = getattr(handler, "client_address", ("127.0.0.1", 0))[0]
    try:
        return ipaddress.ip_address(client).is_loopback
    except ValueError:
        return client == "localhost"


def _request_capability(handler: BaseHTTPRequestHandler) -> str:
    return handler.headers.get("X-Rta-Smriti-Token") or ""


def is_authorized_request(handler: BaseHTTPRequestHandler, config: ConsoleConfig) -> bool:
    supplied = _request_capability(handler)
    return bool(supplied) and hmac.compare_digest(supplied, config.capability_token)


def make_handler(config: ConsoleConfig):
    static_dir = Path(__file__).resolve().parent / "static"
    project_refresh_lock = threading.Lock()
    recovery_lock = threading.Lock()
    cancel_lock = threading.Lock()
    pending_checks = {}

    class ConsoleHandler(BaseHTTPRequestHandler):
        server_version = "RtaSmritiConsole/0.1"

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, format, *args):  # noqa: A003
            sys.stderr.write("[rta-console] " + (format % args) + "\n")

        def _security_headers(self) -> None:
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")

        def _json(self, payload: dict, status: int = 200) -> None:
            # A threaded client can issue its next request as soon as it receives
            # this response. Release SQLite WAL/SHM state before that boundary.
            _close_request_databases()
            body = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self._security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _file(self, path: Path) -> None:
            resolved = path.resolve()
            if not resolved.exists() or not resolved.is_file():
                self.send_error(404)
                return
            body = resolved.read_bytes()
            ctype = mimetypes.guess_type(str(resolved))[0] or "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "public, max-age=31536000, immutable" if "assets" in resolved.parts else "no-store")
            self._security_headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            _begin_request_database_scope()
            parsed = urlparse(self.path)
            try:
                if not is_local_request(self):
                    self._json({"status": "error", "error": {"type": "Forbidden", "message": "non-loopback request rejected"}}, status=403)
                    return
                if parsed.path.startswith("/api/") and (not is_authorized_request(self, config) or not is_local_origin(self)):
                    self._json({"status": "error", "error": {"type": "Forbidden", "message": "valid local capability required"}}, status=403)
                    return
                if parsed.path == "/api/runtime-health":
                    self._json({"status": "ok", "instance_id": config.instance_id})
                    return
                if parsed.path == "/api/bootstrap":
                    self._json(dashboard_bootstrap_snapshot(config))
                    return
                if parsed.path == "/api/health":
                    self._json(dashboard_snapshot(config))
                    return
                if parsed.path == "/api/projects":
                    q = _query(self)
                    preferred = resolve_brain_db(config, q["db_path"]) if q.get("db_path") else None
                    if not project_refresh_lock.acquire(blocking=False):
                        self._json({
                            "status": "partial", "project_scan_state": "deferred",
                            "projects": [], "reason": "another_project_refresh_is_running",
                        })
                        return
                    try:
                        projects = scan_brain_databases(
                            config.brain_dir,
                            preferred_database=preferred,
                            preferred_project=q.get("project"),
                        )
                    finally:
                        project_refresh_lock.release()
                    complete = all(item.get("ready") for item in projects)
                    self._json({
                        "status": "ok" if complete else "partial",
                        "project_scan_state": "ready" if complete else "partial",
                        "projects": projects,
                    })
                    return
                if parsed.path == "/api/project-health":
                    q = _query(self)
                    database = resolve_brain_db(config, q["db_path"])
                    projects = scan_brain_databases(
                        config.brain_dir,
                        database=database,
                        project=q["project"],
                    )
                    if len(projects) != 1:
                        self._json(
                            {
                                "status": "error",
                                "error": {
                                    "type": "NotFound",
                                    "message": "exact project brain was not found",
                                },
                            },
                            status=404,
                        )
                        return
                    self._json({"status": "ok", "project": projects[0]})
                    return
                if parsed.path == "/api/memories":
                    q = _query(self)
                    self._json(
                        read_memories(
                            resolve_brain_db(config, q["db_path"]),
                            q["project"],
                            query=q.get("query", ""),
                            memory_type=q.get("type", ""),
                            pramana=q.get("pramana", ""),
                            status=q.get("status", ""),
                            limit=int(q.get("limit", "100")),
                        )
                    )
                    return
                if parsed.path == "/api/files":
                    q = _query(self)
                    self._json(
                        read_file_tree(
                            resolve_brain_db(config, q["db_path"]),
                            q["project"],
                            prefix=q.get("prefix", ""),
                            query=q.get("query", ""),
                            limit=int(q.get("limit", str(MAX_TREE_ITEMS))),
                        )
                    )
                    return
                if parsed.path == "/api/file-preview":
                    q = _query(self)
                    self._json(
                        read_file_preview(
                            resolve_brain_db(config, q["db_path"]),
                            q["project"],
                            q["path"],
                        )
                    )
                    return
                if parsed.path == "/api/graph":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(graph(conn, project=q["project"], limit=int(q.get("limit", "120"))))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/stale-check":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(stale_check(conn, project=q["project"]))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/settings":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        settings = get_project_settings(conn, q["project"])
                        root_row = conn.execute(
                            "SELECT root_path FROM projects WHERE name = ?", (q["project"],)
                        ).fetchone()
                        self._json({
                            "status": "ok", "settings": settings,
                            "parser_capabilities": ParserRegistry(
                                lsp_command=settings["lsp_command"],
                                lsp_auto_discovery=bool(settings["lsp_auto_discovery"]),
                                lsp_discovery_excluded_root=Path(root_row["root_path"]) if root_row and root_row["root_path"] else None,
                            ).capabilities(),
                        })
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/watcher":
                    q = _query(self)
                    db_path = resolve_brain_db(config, q["db_path"])
                    self._json(watcher_status(db_path, q["project"]))
                    return
                if parsed.path == "/api/continuity":
                    q = _query(self)
                    db_path = resolve_brain_db(config, q["db_path"])
                    self._json(continuity_status(db_path, q["project"], include_binding_diagnostics=False))
                    return
                if parsed.path == "/api/lifecycle":
                    q = _query(self)
                    db_path = resolve_brain_db(config, q["db_path"])
                    deadline = time.monotonic() + HEALTH_SCAN_BUDGET_SECONDS
                    try:
                        conn = _open_db_read_only(db_path, deadline=deadline)
                        try:
                            root = _project_root(conn, q["project"])
                        finally:
                            conn.close()
                        result = inspect_lifecycle(
                            {
                                "tool_root": config.tool_root,
                                "brain_dir": config.brain_dir,
                                "db_path": db_path,
                                "project": q["project"],
                                "root": root,
                            }, deadline=deadline,
                        )
                    except (OSError, sqlite3.Error) as exc:
                        if not _health_check_deferred(exc, deadline):
                            raise
                        result = {
                            "status": "partial", "unavailable": True,
                            "continuation_ready": False,
                            "manual_continuation_ready": False,
                            "health_axes": {
                                "database_health": {"state": "deferred"},
                                "project_integrity": {"state": "unavailable"},
                                "capture_health": {"state": "unavailable"},
                                "continuation_health": {"state": "unavailable"},
                                "mcp_health": {"state": "unavailable"},
                                "federation_health": {"state": "unavailable"},
                            },
                            "reason_codes": ["health_verification_deferred"],
                            "guidance": "Lifecycle verification deferred. Retry when idle or use explicit CLI verification; no health verdict was issued.",
                        }
                    self._json(_public_lifecycle_payload(result))
                    return
                if parsed.path == "/api/federation":
                    q = _query(self)
                    result = read_federation_inventory(
                        resolve_brain_db(config, q["db_path"]),
                        q["project"],
                        actor_peer_id=q.get("actor_peer_id"),
                    )
                    result["mutations_enabled"] = bool(
                        config.federation_identity_root
                        and config.federation_passphrase_file
                    )
                    self._json(result)
                    return
                if parsed.path == "/api/checkpoint":
                    q = _query(self)
                    db_path = resolve_brain_db(config, q["db_path"])
                    conn = _open_db(db_path)
                    try:
                        self._json({
                            "status": "ok",
                            "project": q["project"],
                            "checkpoint": latest_checkpoint(conn, q["project"]),
                            "readiness": (
                                checkpoint_status_snapshot(conn, db_path, q["project"])
                                if q.get("mode") == "summary"
                                else operational_readiness(
                                    conn, q["project"], lifecycle=continuity_status(db_path, q["project"], include_binding_diagnostics=False),
                                    include_event_count=False,
                                )
                            ),
                        })
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/continuation-prompt":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json({"status": "ok", "project": q["project"], "prompt": build_continuation_prompt(conn, q["project"])})
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/mcp-config":
                    q = _query(self)
                    db_path = resolve_brain_db(config, q["db_path"])
                    self._json(mcp_config_payload(str(db_path), q["project"], q.get("name", "rta-smriti"), config.tool_root))
                    return
                if parsed.path == "/api/graph-query":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(graph_query(
                            conn, project=q["project"], query_type=q.get("type", "impact"),
                            target=q["target"], depth=int(q.get("depth", "2")), limit=int(q.get("limit", "100")),
                        ))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/retrieval-diagnostics":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(retrieval_diagnostics(
                            conn, q["query"], project=q["project"], limit=int(q.get("limit", "8")),
                        ))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/workspaces":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(get_workspace(conn, q["workspace"]) if q.get("workspace") else list_workspaces(conn))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/integrity":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(integrity_diagnostics(conn, project=q["project"]))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/workspace-health":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(workspace_health(conn, q["workspace"]))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/workspace-search":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(search_workspace(
                            conn, workspace=q["workspace"], query=q["query"],
                            limit_per_project=int(q.get("limit", "4")),
                        ))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/governance":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        policies = list_policies(
                            conn,
                            project=q["project"],
                            include_retired=q.get("include_retired", "").lower() in {"1", "true", "yes"},
                        )
                        receipts = list_receipts(
                            conn,
                            project=q["project"],
                            limit=int(q.get("limit", "50")),
                        )
                        self._json({
                            "status": "ok",
                            "project": q["project"],
                            "policies": policies["policies"],
                            "receipts": receipts["receipts"],
                        })
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/truth":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        mode = q.get("mode", "overview")
                        if mode == "overview":
                            result = truth_overview(
                                conn, project=q["project"],
                                limit=int(q.get("limit", "100")),
                            )
                        elif mode == "current":
                            result = truth_current(
                                conn, project=q["project"], claim_id=q["claim_id"],
                                valid_at=q.get("valid_at"),
                            )
                        elif mode == "history":
                            result = truth_history(
                                conn, project=q["project"], claim_id=q["claim_id"],
                                limit=int(q.get("limit", "100")),
                            )
                        elif mode == "explain":
                            result = truth_explain(
                                conn, project=q["project"], claim_id=q["claim_id"],
                                valid_at=q.get("valid_at"),
                            )
                        elif mode == "as-of":
                            result = truth_as_of(
                                conn, project=q["project"], claim_id=q["claim_id"],
                                valid_at=q["valid_at"],
                                recorded_sequence=int(q["recorded_sequence"]),
                            )
                        elif mode == "diff":
                            result = truth_diff(
                                conn, project=q["project"],
                                from_sequence=int(q["from_sequence"]),
                                to_sequence=int(q["to_sequence"]),
                                valid_at=q["valid_at"],
                                limit=int(q.get("limit", "100")),
                            )
                        elif mode == "at-commit":
                            result = truth_at_commit(
                                conn, project=q["project"], claim_id=q["claim_id"],
                                commit=q["commit"], valid_at=q["valid_at"],
                            )
                        elif mode == "validator-history":
                            result = validator_history(
                                conn, project=q["project"],
                                validator_id=q["validator_id"],
                                limit=int(q.get("limit", "100")),
                            )
                        elif mode == "ledger":
                            result = verify_ledger(conn, project=q["project"])
                        else:
                            raise ValueError(f"unsupported truth query mode: {mode}")
                    finally:
                        conn.close()
                    self._json(redact_truth_for_operator(result))
                    return
                if parsed.path == "/api/capture":
                    q = _query(self)
                    database = resolve_brain_db(config, q["db_path"])
                    conn = _open_db_read_only(database)
                    try:
                        project = q["project"]
                        mode = str(q.get("mode", "overview")).strip().lower()
                        root = _project_root(conn, project)
                        if mode == "overview":
                            result = capture_status_report(
                                conn, database=database, project=project,
                            )
                        elif mode == "sources":
                            result = list_capture_sources(conn, project=project)
                        elif mode == "policies":
                            result = list_capture_policies(
                                conn,
                                project=project,
                                include_retired=q.get("include_retired", "").lower()
                                in {"1", "true", "yes"},
                            )
                        elif mode in {"timeline", "replay"}:
                            replay_mode = (
                                "chronological" if mode == "timeline"
                                else str(q.get("replay_mode", "chronological"))
                            )
                            result = capture_replay(
                                conn,
                                project=project,
                                active_root=root,
                                mode=replay_mode,
                                after_sequence=int(q.get("after_sequence", "0")),
                                limit=int(q.get("limit", "100")),
                                privacy_ceiling=q.get("privacy_ceiling", "internal"),
                            )
                        elif mode == "diagnostics":
                            result = capture_diagnostics(
                                conn,
                                database=database,
                                project=project,
                                active_root=root,
                            )
                        else:
                            raise ValueError("capture mode must be overview, sources, policies, timeline, replay, or diagnostics")
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/cognition":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        self._json(cognition_snapshot(
                            conn,
                            project=q["project"],
                            active_root=_project_root(conn, q["project"]),
                            include_change_impact=q.get("include_change_impact", "true").casefold()
                            not in {"0", "false", "no"},
                        ))
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/multimodal":
                    q = _query(self)
                    conn = _open_db(resolve_brain_db(config, q["db_path"]))
                    try:
                        project = q["project"]
                        mode = str(q.get("mode", "sources")).strip().casefold()
                        if mode == "sources":
                            result = list_multimodal_evidence(
                                conn, project=project, limit=int(q.get("limit", "100"))
                            )
                        elif mode == "derivations":
                            result = list_multimodal_derivations(
                                conn,
                                project=project,
                                source_id=q["source_id"],
                                include_text=q.get("include_text", "false").casefold()
                                in {"1", "true", "yes"},
                                limit=int(q.get("limit", "100")),
                            )
                        elif mode == "verify":
                            result = verify_multimodal_source(
                                conn,
                                project=project,
                                active_root=_project_root(conn, project),
                                source_id=q["source_id"],
                            )
                        elif mode == "export":
                            result = export_multimodal_manifest(
                                conn,
                                project=project,
                                audience=q.get("audience", "local"),
                                limit=int(q.get("limit", "1000")),
                            )
                        else:
                            raise ValueError("multimodal mode must be sources, derivations, verify, or export")
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if parsed.path == "/api/publish-readiness":
                    self._json(publish_readiness(config.tool_root))
                    return
                if parsed.path == "/favicon.ico":
                    self.send_response(204)
                    self.end_headers()
                    return
                asset = resolve_static_asset(static_dir, parsed.path)
                if asset is None:
                    self.send_error(404)
                    return
                self._file(asset)
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                self._json({"status": "error", "error": {"type": exc.__class__.__name__, "message": str(exc)}}, status=400)
            except Exception as exc:
                self._json({"status": "error", "error": {"type": exc.__class__.__name__, "message": "request could not be completed"}}, status=500)

        def do_POST(self) -> None:
            _begin_request_database_scope()
            try:
                if not is_local_request(self) or not is_local_origin(self) or not is_authorized_request(self, config):
                    self._json({"status": "error", "error": {"type": "Forbidden", "message": "valid local capability required"}}, status=403)
                    return
                if (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower() != "application/json":
                    self._json({"status": "error", "error": {"type": "UnsupportedMediaType", "message": "application/json is required"}}, status=415)
                    return
                payload = _read_body(self)
                if self.path == "/api/federation":
                    database = resolve_brain_db(config, payload["db_path"])
                    self._json(
                        run_federation_console_action(
                            config,
                            database,
                            str(payload["project"]),
                            payload,
                        )
                    )
                    return
                if self.path == "/api/lifecycle":
                    database = resolve_brain_db(config, payload["db_path"])
                    conn = _open_db(database)
                    try:
                        project = str(payload["project"])
                        root = _project_root(conn, project)
                    finally:
                        conn.close()
                    sessions_root_value = payload.get("sessions_root")
                    request = {
                        "tool_root": config.tool_root,
                        "brain_dir": config.brain_dir,
                        "db_path": database,
                        "project": project,
                        "root": root,
                        "sessions_root": Path(
                            str(sessions_root_value)
                            if sessions_root_value
                            else config.sessions_root or Path.home() / ".codex" / "sessions"
                        ).expanduser().resolve(),
                    }
                    action = str(payload.get("action") or "inspect")
                    try:
                        if action == "inspect":
                            result = inspect_lifecycle(request)
                        elif action == "plan":
                            result = _plan_lifecycle_operation(request, payload)
                        elif action == "apply":
                            plan = plan_lifecycle(
                                request, dict(payload["desired_state"])
                            )
                            result = apply_lifecycle(
                                plan,
                                _lifecycle_confirmation(payload),
                            )
                        elif action == "verify":
                            result = verify_lifecycle(
                                request, str(payload.get("proof_level") or "process")
                            )
                        elif action == "repair":
                            result = repair_lifecycle(
                                request,
                                _lifecycle_confirmation(payload),
                            )
                        elif action == "stop":
                            result = stop_lifecycle(
                                request,
                                _lifecycle_confirmation(payload),
                            )
                        elif action == "remove":
                            result = remove_lifecycle(
                                request,
                                _lifecycle_confirmation(payload),
                            )
                        else:
                            raise ValueError("unknown lifecycle action")
                    except (
                        LifecycleOperationInProgressError,
                        PermissionError,
                        StaleLifecyclePlanError,
                    ):
                        self._json(
                            {
                                "status": "error",
                                "error": {
                                    "type": "LifecycleConflict",
                                    "message": "lifecycle state or confirmation changed; inspect and plan again",
                                },
                            },
                            status=409,
                        )
                        return
                    self._json(_public_lifecycle_payload(result))
                    return
                if self.path == "/api/context-compiler":
                    database = resolve_brain_db(config, payload["db_path"])
                    conn = _open_db(database)
                    try:
                        project = str(payload["project"])
                        action = str(payload["action"])
                        if action == "authorize-and-compile":
                            profile = ensure_context_agent_profile(
                                conn,
                                project=project,
                                profile_id=str(payload["profile_id"]),
                                actor_id="dashboard-operator",
                                max_input_tokens=int(payload["max_input_tokens"]),
                                privacy_ceiling=str(
                                    payload.get("privacy_ceiling", "internal")
                                ),
                            )
                            contract = build_task_contract(
                                project=project,
                                agent_profile_id=str(payload["profile_id"]),
                                objective=str(payload["objective"]),
                                actor_id="dashboard-operator",
                                comparison_modes=list(payload.get("comparison_modes", [])),
                                compiler_mode=str(payload.get("compiler_mode", "balanced")),
                                max_input_tokens=int(payload["max_input_tokens"]),
                                privacy_ceiling=str(
                                    payload.get("privacy_ceiling", "internal")
                                ),
                            )
                            authorized = authorize_context_contract(
                                conn,
                                project=project,
                                agent_profile_version_id=profile[
                                    "agent_profile_version_id"
                                ],
                                contract=contract,
                                actor_id="dashboard-operator",
                            )
                            result = compile_context_for_agent(
                                conn,
                                db_path=database,
                                project=project,
                                active_root=_project_root(conn, project),
                                task_contract_id=authorized["task_contract_id"],
                                principal_id=str(payload["principal_id"]),
                                session_id=str(payload["session_id"]),
                                variant_id=str(payload.get("variant", "primary")),
                            )
                            result["authorization"] = {
                                "task_contract_id": authorized["task_contract_id"],
                                "contract_id": authorized["contract_id"],
                                "agent_profile_version_id": profile[
                                    "agent_profile_version_id"
                                ],
                            }
                        elif action == "explain":
                            result = explain_context_for_agent(
                                conn,
                                db_path=database,
                                project=project,
                                compilation_id=str(payload["compilation_id"]),
                                principal_id=str(payload["principal_id"]),
                                session_id=str(payload["session_id"]),
                            )
                        elif action == "audit":
                            result = audit_context_for_operator(
                                conn,
                                db_path=database,
                                project=project,
                                compilation_id=str(payload["compilation_id"]),
                                operator_id="dashboard-operator",
                                session_id=str(payload["session_id"]),
                            )
                        elif action == "outcome":
                            result = record_context_outcome_for_operator(
                                conn,
                                db_path=database,
                                project=project,
                                compilation_id=str(payload["compilation_id"]),
                                operator_id="dashboard-operator",
                                session_id=str(payload["session_id"]),
                                outcome=dict(payload["outcome"]),
                            )
                        elif action == "revoke":
                            result = revoke_context_compilation_grant(
                                conn,
                                db_path=database,
                                project=project,
                                compilation_id=str(payload["compilation_id"]),
                                operator_id="dashboard-operator",
                                reason=str(payload["reason"]),
                            )
                        else:
                            raise ValueError("unknown context compiler action")
                    finally:
                        conn.close()
                    self._json(result)
                    return
                if self.path == "/api/impact":
                    action = payload.get("action", "inspect")
                    if action not in ("inspect", "preview"):
                        raise ValueError("impact action must be inspect or preview")
                    conn = _open_db_read_only(resolve_brain_db(config, payload["db_path"]))
                    try:
                        limit_impact_connection(conn)
                        options = dict(project=payload["project"], target=payload.get("target"),
                            depth=payload.get("depth", 2), limit=payload.get("limit", 60),
                            max_chars=payload.get("max_chars", 8000))
                        result = (impact_report(conn, **options) if action == "inspect" else
                            impact_preview(conn, **options, revision=payload.get("revision"),
                                           source_ids=payload.get("source_ids")))
                    finally:
                        conn.close()
                    self._json(result)
                    return
                if self.path == "/api/recovery":
                    from .recovery import bounded_resume, interrupted_verification, recovery_review

                    mode = payload.get("mode", "preview")
                    if mode not in ("preview", "review", "verify", "cancel"):
                        raise ValueError("invalid recovery mode")
                    database = resolve_brain_db(config, payload["db_path"])
                    project = payload["project"]
                    target = payload.get("target")
                    request_id = payload.get("request_id")
                    if not isinstance(project, str) or ((request_id is not None or mode == "cancel") and
                            (not isinstance(request_id, str) or not re.fullmatch("[0-9a-f]{32}", request_id))):
                        raise ValueError("invalid recovery request")
                    key = (database, project, request_id)
                    if mode == "cancel":
                        with cancel_lock:
                            pending = pending_checks.get(key)
                            if pending is not None:
                                pending.set()
                        self._json({"status": "ok", "requested": pending is not None})
                        return
                    if not recovery_lock.acquire(blocking=False):
                        raise ValueError("A recovery check is already running. Retry when it finishes.")
                    stop = threading.Event()
                    try:
                        if mode == "verify" and request_id:
                            with cancel_lock:
                                pending_checks[key] = stop
                        conn = _open_db_read_only(database)
                        try:
                            if mode == "verify":
                                checkpoint = latest_checkpoint(conn, project, initialize_schema=False)
                                version = (checkpoint or {}).get("version", 0)
                                if payload.get("expected_version") != version:
                                    raise ValueError("Checkpoint changed. Refresh Passport before verifying.")
                                check = bounded_resume(conn, project, payload.get("task"), target=target,
                                                       cancelled=stop.is_set)
                                result = {key: check[key] for key in (
                                    "status", "safe_to_resume", "reasons", "scope", "next_action"
                                ) if key in check}
                                current = latest_checkpoint(conn, project, initialize_schema=False)
                                if (current or {}).get("version", 0) != version:
                                    raise ValueError("Checkpoint changed during verification. Refresh Passport.")
                                result.update(can_act=False, verification="task", checkpoint_version=version)
                            else:
                                result = recovery_review(conn, project, target=target,
                                                         reconcile=mode == "review", local=True)
                        finally:
                            conn.close()
                    finally:
                        with cancel_lock:
                            pending_checks.pop(key, None)
                        recovery_lock.release()
                    if stop.is_set():
                        result = interrupted_verification("verification_cancelled")
                    self._json(result)
                    return
                if self.path == "/api/passport":
                    action = payload.get("action", "inspect")
                    if action not in ("inspect", "preview"):
                        raise ValueError("Passport action must be inspect or preview")
                    conn = _open_db_read_only(resolve_brain_db(config, payload["db_path"]))
                    try:
                        result = (
                            passport_snapshot(conn, payload["project"])
                            if action == "inspect" else local_passport_preview(
                                conn, payload["project"], payload.get("revision"), payload.get("selection"),
                                target=payload.get("target"), include_revision=payload.get("include_revision", False),
                                expected_stamp=payload.get("review_stamp"),
                            )
                        )
                    finally:
                        conn.close()
                    self._json(result)
                    return
                if self.path == "/api/context-pack":
                    conn = _open_db_read_only(resolve_brain_db(config, payload["db_path"]))
                    try:
                        result = {
                            "status": "ok",
                            "pack": build_context_pack(
                                conn,
                                payload["task"],
                                project=payload["project"],
                                limit=int(payload.get("limit", 8)),
                                max_tokens=int(payload.get("max_tokens", 4_000)),
                            ),
                        }
                    finally:
                        conn.close()
                    self._json(result)
                    return
                if self.path == "/api/search":
                    conn = _open_db_read_only(resolve_brain_db(config, payload["db_path"]))
                    try:
                        result = search(conn, payload["query"], project=payload.get("project"), limit=int(payload.get("limit", 8)), record_recall=False)
                        result["access"] = {"mode": "read_only", "writes_performed": False}
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if self.path == "/api/truth":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        project = str(payload["project"])
                        root = _project_root(conn, project)
                        action = str(payload["action"])
                        common = {
                            "project": project,
                            "active_root": root,
                            "actor_type": "operator",
                            "actor_id": "dashboard-operator",
                            "source": "dashboard",
                        }
                        if action == "assert":
                            result = append_claim(
                                conn, **common,
                                claim_id=payload.get("claim_id"),
                                subject=str(payload["subject"]),
                                predicate=str(payload["predicate"]),
                                value=payload["value"],
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                                valid_from=payload.get("valid_from"),
                                valid_to=payload.get("valid_to"),
                                expires_at=payload.get("expires_at"),
                                epistemic_state=str(payload.get("state", "observed")),
                                state_reason=str(payload.get("reason", "")),
                                authority_class="operator",
                                confidence=float(payload.get("confidence", 1.0)),
                                verification_status=str(payload.get("verification_status", "unverified")),
                                privacy_class=str(payload.get("privacy_class", "internal")),
                            )
                        elif action == "revise":
                            result = revise_claim(
                                conn, **common, claim_id=str(payload["claim_id"]),
                                value=payload["value"], reason=str(payload["reason"]),
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                                valid_from=payload.get("valid_from"),
                                valid_to=payload.get("valid_to"),
                            )
                        elif action == "state":
                            result = change_claim_state(
                                conn, **common, claim_id=str(payload["claim_id"]),
                                new_state=str(payload["state"]), reason=str(payload["reason"]),
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                            )
                        elif action == "relate":
                            result = relate_claims(
                                conn, **common, relation_id=payload.get("relation_id"),
                                from_claim_id=str(payload["from_claim_id"]),
                                relation_type=str(payload["relation_type"]),
                                to_claim_id=str(payload["to_claim_id"]),
                                confidence=float(payload.get("confidence", 0.7)),
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                            )
                        elif action == "evidence":
                            provenance = payload.get("provenance", {})
                            if not isinstance(provenance, dict):
                                raise ValueError("truth evidence provenance must be an object")
                            result = attach_evidence(
                                conn, **common, claim_id=str(payload["claim_id"]),
                                evidence_id=str(payload["evidence_id"]),
                                source_identifier=str(payload["source_identifier"]),
                                source_hash=payload.get("source_hash"),
                                method=str(payload["method"]),
                                polarity=str(payload["polarity"]),
                                authority_class="operator",
                                confidence=float(payload.get("confidence", 1.0)),
                                uncertainty=str(payload.get("uncertainty", "")),
                                provenance=provenance,
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                                verification_status=str(payload.get("verification_status", "unverified")),
                                privacy_class=str(payload.get("privacy_class", "internal")),
                            )
                        elif action == "abstain":
                            result = record_abstention(
                                conn, **common, abstention_id=payload.get("abstention_id"),
                                query_scope=str(payload["query_scope"]),
                                missing_evidence=list(payload.get("missing_evidence", [])),
                                unresolved_conflicts=list(payload.get("unresolved_conflicts", [])),
                                minimum_revalidation_action=str(payload["minimum_revalidation_action"]),
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                            )
                        elif action == "validator-add":
                            validator_type = str(payload["validator_type"])
                            if validator_type == "command_exit":
                                raise ValueError("command validators must be defined and run from the owner CLI")
                            config_payload = payload.get("config", {})
                            if not isinstance(config_payload, dict):
                                raise ValueError("validator config must be an object")
                            result = define_validator(
                                conn, **common, validator_id=str(payload["validator_id"]),
                                validator_type=validator_type, claim_id=str(payload["claim_id"]),
                                config=config_payload, failure_effect=str(payload["failure_effect"]),
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                            )
                        elif action == "validator-run":
                            result = run_validator(
                                conn, **common, validator_id=str(payload["validator_id"]),
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                                allow_command=False, trusted_executables=(),
                            )
                        elif action == "anchor":
                            result = observe_repository_anchor(
                                conn, **common, anchor_id=str(payload["anchor_id"]),
                                idempotency_key=str(payload["idempotency_key"]),
                                expected_stream_version=int(payload["expected_version"]),
                            )
                        elif action == "rebuild":
                            result = rebuild_projections(
                                conn, project=project, active_root=root,
                            )
                        else:
                            raise ValueError(f"unsupported truth action: {action}")
                    finally:
                        conn.close()
                    self._json(redact_truth_for_operator(result))
                    return
                if self.path == "/api/memory":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        self._json(
                            remember(
                                conn,
                                payload["text"],
                                project=payload["project"],
                                memory_type=payload.get("type", "fact"),
                                pramana=payload.get("pramana", "smriti"),
                                confidence=float(payload.get("confidence", 0.75)),
                                priority=int(payload.get("priority", 5)),
                                provenance=payload.get("provenance"),
                            )
                        )
                    finally:
                        conn.close()
                    return
                if self.path == "/api/checkpoint":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        self._json(
                            save_checkpoint(
                                conn,
                                project=payload["project"],
                                objective=payload["objective"],
                                verified_evidence=payload.get("verified_evidence", ""),
                                remaining_gaps=payload.get("remaining_gaps", ""),
                                next_action=payload.get("next_action", ""),
                                prohibited_repetition=payload.get("prohibited_repetition", ""),
                                expected_version=payload.get("expected_version"),
                            )
                        )
                    finally:
                        conn.close()
                    return
                if self.path == "/api/reflect":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        self._json(reflect(conn, project=payload["project"]))
                    finally:
                        conn.close()
                    return
                if self.path == "/api/ingest-repo":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        row = conn.execute("SELECT root_path FROM projects WHERE name = ?", (payload["project"],)).fetchone()
                        if not row or not row["root_path"]:
                            raise ValueError("project has no repository path to refresh")
                        self._json(ingest_repo(conn, Path(row["root_path"]), project=payload["project"], force=bool(payload.get("force", False))))
                    finally:
                        conn.close()
                    return
                if self.path == "/api/settings":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        settings = update_project_settings(conn, payload["project"], payload.get("settings", {}))
                        root_row = conn.execute(
                            "SELECT root_path FROM projects WHERE name = ?", (payload["project"],)
                        ).fetchone()
                        self._json({
                            "status": "ok", "settings": settings,
                            "parser_capabilities": ParserRegistry(
                                lsp_command=settings["lsp_command"],
                                lsp_auto_discovery=bool(settings["lsp_auto_discovery"]),
                                lsp_discovery_excluded_root=Path(root_row["root_path"]) if root_row and root_row["root_path"] else None,
                            ).capabilities(),
                        })
                    finally:
                        conn.close()
                    return
                if self.path == "/api/watcher":
                    db_path = resolve_brain_db(config, payload["db_path"])
                    project = str(payload["project"])
                    action = str(payload.get("action", "status"))
                    if action == "stop":
                        self._json(stop_watcher(db_path, project))
                        return
                    if action != "start":
                        raise ValueError("watcher action must be start or stop")
                    conn = _open_db(db_path)
                    try:
                        row = conn.execute(
                            "SELECT root_path FROM projects WHERE name = ?", (project,)
                        ).fetchone()
                    finally:
                        conn.close()
                    if not row or not row["root_path"]:
                        raise ValueError("project has no repository path to watch")
                    self._json(
                        start_watcher(
                            db_path,
                            Path(row["root_path"]),
                            project,
                            interval_seconds=float(payload.get("interval", 5.0)),
                        )
                    )
                    return
                if self.path == "/api/continuity":
                    db_path = resolve_brain_db(config, payload["db_path"])
                    project = str(payload["project"])
                    action = str(payload.get("action", "status"))
                    if action == "stop":
                        self._json(stop_continuity(db_path, project))
                        return
                    if action != "start":
                        raise ValueError("continuity action must be start or stop")
                    conn = _open_db(db_path)
                    try:
                        row = conn.execute("SELECT root_path FROM projects WHERE name = ?", (project,)).fetchone()
                    finally:
                        conn.close()
                    if not row or not row["root_path"]:
                        raise ValueError("project has no canonical root for continuity capture")
                    self._json(
                        start_continuity(
                            db_path,
                            Path(row["root_path"]),
                            project,
                            Path(payload.get("sessions_root") or (Path.home() / ".codex" / "sessions")),
                            interval_seconds=float(payload.get("interval", 2.0)),
                            inactivity_seconds=float(payload.get("inactivity", 900.0)),
                        )
                    )
                    return
                if self.path == "/api/capture":
                    database = resolve_brain_db(config, payload["db_path"])
                    project = str(payload["project"])
                    action = str(payload.get("action", "status")).strip().lower()
                    if action == "daemon-start":
                        conn = _open_db(database)
                        try:
                            _project_root(conn, project)
                        finally:
                            conn.close()
                        self._json(start_capture(
                            database,
                            interval_seconds=float(payload.get("interval", 1.0)),
                            batch_size=int(payload.get("batch_size", 100)),
                        ))
                        return
                    if action == "daemon-stop":
                        conn = _open_db(database)
                        try:
                            _project_root(conn, project)
                        finally:
                            conn.close()
                        self._json(stop_capture(
                            database, timeout=float(payload.get("timeout", 10.0)),
                        ))
                        return
                    conn = _open_db(database)
                    try:
                        root = _project_root(conn, project)
                        if action == "policy-preview":
                            policy = _capture_policy_from_payload(payload)
                            result = {
                                "status": "ok",
                                "policy": policy.as_dict(),
                                "policy_digest": policy.digest,
                                "writes_state": False,
                            }
                        elif action == "policy-register":
                            policy = _capture_policy_from_payload(payload)
                            result = register_policy(
                                conn,
                                project=project,
                                active_root=root,
                                policy_id=payload.get("policy_id", policy.profile),
                                policy_version=int(payload.get("policy_version", 1)),
                                policy=policy,
                            )
                        elif action == "policy-retire":
                            result = retire_capture_policy(
                                conn,
                                project=project,
                                active_root=root,
                                policy_digest=payload["policy_digest"],
                            )
                        elif action == "source-state":
                            result = set_capture_source_state(
                                conn,
                                project=project,
                                active_root=root,
                                source_id=payload["source_id"],
                                state=payload["state"],
                            )
                        elif action == "bind-session":
                            result = bind_session(
                                conn,
                                database=database,
                                project=project,
                                active_root=root,
                                source_id=payload["source_id"],
                                external_session_id=payload["external_session_id"],
                                cursor_kind=payload.get("cursor_kind", "sequence"),
                                start_cursor=str(payload.get("start_cursor", "0")),
                                operator_id="dashboard-operator",
                            )
                        elif action == "close-session":
                            result = close_session_binding(
                                conn,
                                database=database,
                                project=project,
                                active_root=root,
                                binding_id=payload["binding_id"],
                                operator_id="dashboard-operator",
                            )
                        elif action in {"retention-preview", "retention-confirm"}:
                            result = control_capture_retention(
                                conn,
                                project=project,
                                active_root=root,
                                policy_digest=payload["policy_digest"],
                                run_id=payload["run_id"],
                                actor_id="dashboard-operator",
                                batch_size=int(payload.get("batch_size", 100)),
                                confirm=action == "retention-confirm",
                                confirmation_token=payload.get("confirmation_token"),
                            )
                        elif action in {"redaction-preview", "export"}:
                            result = export_capture_events(
                                conn,
                                project=project,
                                active_root=root,
                                after_sequence=int(payload.get("after_sequence", 0)),
                                limit=int(payload.get("limit", 100)),
                                privacy_ceiling=payload.get("privacy_ceiling", "internal"),
                                max_bytes=int(payload.get("max_bytes", 2_000_000)),
                            )
                            if action == "redaction-preview":
                                result = {**result, "operation": "redaction-preview", "writes_state": False}
                        elif action in {"deletion-preview", "deletion-confirm"}:
                            result = delete_capture_content(
                                conn,
                                project=project,
                                active_root=root,
                                scope=payload["scope"],
                                scope_token=payload["scope_token"],
                                reason_class=payload.get("reason_class", "operator-request"),
                                actor_id="dashboard-operator",
                                policy_digest=payload["policy_digest"],
                                confirm=action == "deletion-confirm",
                                confirmation_token=payload.get("confirmation_token"),
                                secure_compact=payload.get("secure_compact", False),
                            )
                        else:
                            raise ValueError(
                                "capture action must be policy-preview, policy-register, policy-retire, "
                                "source-state, bind-session, close-session, retention-preview, "
                                "retention-confirm, redaction-preview, "
                                "deletion-preview, deletion-confirm, export, daemon-start, or daemon-stop"
                            )
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if self.path == "/api/cognition":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        project = str(payload["project"])
                        root = _project_root(conn, project)
                        action = str(payload.get("action", "")).strip().casefold()
                        if action == "observe":
                            result = record_observation(
                                conn,
                                project=project,
                                active_root=root,
                                observation_id=payload["observation_id"],
                                subsystem=payload["subsystem"],
                                entity_key=payload["entity_key"],
                                expected_state=payload.get("expected_state"),
                                observed_state=payload["observed_state"],
                                status=payload["status"],
                                source_identifier=payload["source_identifier"],
                                source_hash=payload.get("source_hash"),
                                evidence=payload.get("evidence"),
                                observed_at=payload.get("observed_at"),
                                valid_until=payload.get("valid_until"),
                                privacy_class=payload.get("privacy_class", "internal"),
                                sharing_policy=payload.get("sharing_policy", "local-only"),
                            )
                        elif action == "reconcile":
                            result = reconcile_observation(
                                conn,
                                project=project,
                                active_root=root,
                                observation_id=payload["observation_id"],
                                receipt_id=payload["receipt_id"],
                                action="set_status",
                                outcome=payload["status"],
                                reason=payload["reason"],
                                actor_type="operator",
                                actor_id="dashboard-operator",
                                evidence=payload.get("evidence"),
                            )
                        else:
                            raise ValueError("cognition action must be observe or reconcile")
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if self.path == "/api/multimodal":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        project = str(payload["project"])
                        root = _project_root(conn, project)
                        action = str(payload.get("action", "")).strip().casefold()
                        if action == "add":
                            result = ingest_media(
                                conn,
                                project=project,
                                active_root=root,
                                path=payload["path"],
                                privacy_class=payload.get("privacy_class", "internal"),
                                sharing_policy=payload.get("sharing_policy", "local-only"),
                                metadata=payload.get("metadata"),
                                maximum_bytes=int(payload.get("maximum_bytes", 32 * 1024 * 1024)),
                            )
                        elif action == "derive":
                            result = add_derivation(
                                conn,
                                project=project,
                                source_id=payload["source_id"],
                                method=payload["method"],
                                text=payload["text"],
                                confidence=float(payload["confidence"]),
                                verification_status=payload.get("verification_status", "unverified"),
                                tool_identity=payload.get("tool_identity", "dashboard-operator"),
                                model_identity=payload.get("model_identity"),
                                derivation_id=payload.get("derivation_id"),
                                metadata=payload.get("metadata"),
                                actor_type="operator",
                                actor_id="dashboard-operator",
                            )
                        elif action == "redact":
                            result = redact_derivation(
                                conn,
                                project=project,
                                active_root=root,
                                derivation_id=payload["derivation_id"],
                                reason=payload["reason"],
                                actor_type="operator",
                                actor_id="dashboard-operator",
                            )
                        elif action == "delete":
                            result = delete_media(
                                conn,
                                project=project,
                                active_root=root,
                                source_id=payload["source_id"],
                                reason=payload["reason"],
                                actor_type="operator",
                                actor_id="dashboard-operator",
                            )
                        elif action == "retention":
                            result = set_media_retention(
                                conn,
                                project=project,
                                active_root=root,
                                source_id=payload["source_id"],
                                retain_until=payload["retain_until"],
                                actor_type="operator",
                                actor_id="dashboard-operator",
                            )
                        elif action == "purge":
                            dry_run = payload.get("dry_run", True)
                            if type(dry_run) is not bool:
                                raise ValueError("dry_run must be a boolean")
                            result = purge_expired_media(
                                conn,
                                project=project,
                                active_root=root,
                                actor_type="operator",
                                actor_id="dashboard-operator",
                                now=payload.get("now"),
                                dry_run=dry_run,
                            )
                        else:
                            raise ValueError("multimodal action must be add, derive, redact, delete, retention, or purge")
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if self.path == "/api/preflight":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        self._json(preflight(
                            conn,
                            project=payload["project"],
                            action=payload["action"],
                            path=payload.get("path"),
                            completed_checks=payload.get("completed_checks") or [],
                            override_reason=payload.get("override_reason"),
                            actor=payload.get("actor", "operator"),
                            operational_context=(
                                build_operational_context(conn, payload["project"], db_path=resolve_brain_db(config, payload["db_path"]))
                                if bool(payload.get("include_operational_context")) else None
                            ),
                        ))
                    finally:
                        conn.close()
                    return
                if self.path == "/api/governance-policy":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        policy_action = str(payload.get("action", "create")).strip().lower()
                        if policy_action == "retire":
                            result = retire_policy(
                                conn,
                                project=payload["project"],
                                policy_id=int(payload["policy_id"]),
                                reason=payload["reason"],
                            )
                        elif policy_action == "create":
                            result = create_policy(
                                conn,
                                project=payload["project"],
                                kind=payload["kind"],
                                statement=payload["statement"],
                                effect=payload.get("effect", "warn"),
                                action_contains=payload.get("action_contains", ""),
                                path_glob=payload.get("path_glob", ""),
                                required_check=payload.get("required_check", ""),
                                pramana=payload.get("pramana", "smriti"),
                                confidence=float(payload.get("confidence", 0.75)),
                                provenance=payload.get("provenance"),
                                overrideable=bool(payload.get("overrideable", True)),
                                expires_at=payload.get("expires_at"),
                            )
                        else:
                            raise ValueError("governance policy action must be create or retire")
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if self.path == "/api/workspace":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        action = str(payload.get("action", "create")).strip().lower()
                        if action == "create":
                            result = create_workspace(conn, payload["name"], payload.get("description", ""))
                        elif action == "add":
                            result = add_project_to_workspace(
                                conn, workspace=payload["name"], project=payload["project"], role=payload.get("role", "member"),
                                db_path=resolve_brain_db(config, payload["member_db_path"]) if payload.get("member_db_path") else None,
                            )
                        elif action == "remove":
                            result = remove_project_from_workspace(
                                conn, workspace=payload["name"], project=payload["project"],
                                db_path=resolve_brain_db(config, payload["member_db_path"]) if payload.get("member_db_path") else None,
                            )
                        elif action == "delete":
                            result = delete_workspace(conn, payload["name"])
                        else:
                            raise ValueError("workspace action must be create, add, remove, or delete")
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if self.path == "/api/memory-feedback":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        self._json(apply_memory_feedback(
                            conn, project=payload["project"], memory_id=int(payload["memory_id"]),
                            outcome=payload["outcome"], evidence=payload.get("evidence", ""),
                        ))
                    finally:
                        conn.close()
                    return
                if self.path == "/api/memory-decay":
                    conn = _open_db(resolve_brain_db(config, payload["db_path"]))
                    try:
                        self._json(run_conservative_decay(
                            conn, project=payload["project"],
                            minimum_age_days=int(payload.get("minimum_age_days", 90)), step=float(payload.get("step", 0.03)),
                        ))
                    finally:
                        conn.close()
                    return
                if self.path == "/api/bundle":
                    db_path = resolve_brain_db(config, payload["db_path"])
                    action = str(payload.get("action", "export")).strip().lower()
                    conn = _open_db(db_path)
                    try:
                        if action == "export":
                            export_intent = _bundle_export_intent(config, payload)
                            destination = _authorize_artifact_destinations(
                                config,
                                "bundle-export",
                                [payload["path"]],
                                export_intent,
                                payload.get("destination_confirmation"),
                            )[0]
                            result = export_bundle(
                                conn, destination, projects=payload.get("projects"),
                                include=tuple(payload.get("include") or ("memories", "checkpoints", "policies")),
                                redact=bool(payload.get("redact", True)),
                            )
                        elif action == "preview-export":
                            export_intent = _bundle_export_intent(config, payload)
                            destination = _artifact_destination(payload["path"])
                            result = export_bundle(
                                conn, destination, projects=payload.get("projects"),
                                include=tuple(payload.get("include") or ("memories", "checkpoints", "policies")),
                                redact=bool(payload.get("redact", True)), preview=True,
                            )
                            result = {
                                **result,
                                **_destination_preview(
                                    config,
                                    "bundle-export",
                                    [destination],
                                    export_intent,
                                ),
                            }
                        elif action == "preview-import":
                            result = inspect_bundle(Path(payload["path"]), conn=conn)
                        elif action == "import":
                            result = import_bundle(conn, Path(payload["path"]), conflict=payload.get("conflict", "rename"))
                        else:
                            raise ValueError("bundle action must be export, preview-export, preview-import, or import")
                        self._json(result)
                    finally:
                        conn.close()
                    return
                if self.path == "/api/snapshot":
                    action = str(payload.get("action", "create")).strip().lower()
                    preview = action.startswith("preview-")
                    selected_action = action.removeprefix("preview-")
                    destination_fields = {
                        "keygen": ["path", "public_key_path"],
                        "passphrase-keygen": ["path"],
                        "create": ["path"],
                        "encrypt": ["path"],
                        "restore": ["output_db"],
                    }
                    fields = destination_fields.get(selected_action)
                    destinations = (
                        [_artifact_destination(payload[field]) for field in fields]
                        if fields else []
                    )
                    operation = f"snapshot-{selected_action}"
                    write_intent = (
                        _snapshot_write_intent(config, selected_action, payload)
                        if fields
                        else {}
                    )
                    if preview:
                        if not fields:
                            raise ValueError("only snapshot write operations can be previewed")
                        self._json({
                            "status": "preview",
                            **_destination_preview(
                                config, operation, destinations, write_intent
                            ),
                        })
                        return
                    if fields:
                        destinations = _authorize_artifact_destinations(
                            config,
                            operation,
                            destinations,
                            write_intent,
                            payload.get("destination_confirmation"),
                        )
                    if action == "keygen":
                        self._json(snapshot_keygen(destinations[0], destinations[1]))
                    elif action == "passphrase-keygen":
                        self._json(snapshot_passphrase_keygen(destinations[0]))
                    elif action == "create":
                        db_path = resolve_brain_db(config, payload["db_path"])
                        self._json(snapshot_create(
                            db_path,
                            destinations[0],
                            key_path=Path(payload["key_path"]) if payload.get("key_path") else None,
                            private_key_path=Path(payload["private_key_path"]) if payload.get("private_key_path") else None,
                        ))
                    elif action == "verify":
                        self._json(snapshot_verify(
                            Path(payload["path"]),
                            key_path=Path(payload["key_path"]) if payload.get("key_path") else None,
                            public_key_path=Path(payload["public_key_path"]) if payload.get("public_key_path") else None,
                        ))
                    elif action == "encrypt":
                        db_path = resolve_brain_db(config, payload["db_path"])
                        self._json(snapshot_create_encrypted(
                            db_path, destinations[0], passphrase_path=Path(payload["passphrase_path"]),
                            private_key_path=Path(payload["private_key_path"]) if payload.get("private_key_path") else None,
                        ))
                    elif action == "verify-encrypted":
                        self._json(snapshot_verify_encrypted(
                            Path(payload["path"]), passphrase_path=Path(payload["passphrase_path"]),
                            public_key_path=Path(payload["public_key_path"]) if payload.get("public_key_path") else None,
                        ))
                    elif action == "restore":
                        self._json(snapshot_restore_encrypted(
                            Path(payload["path"]), destinations[0],
                            passphrase_path=Path(payload["passphrase_path"]),
                            public_key_path=Path(payload["public_key_path"]) if payload.get("public_key_path") else None,
                        ))
                    else:
                        raise ValueError(
                            "snapshot action must be create, verify, keygen, passphrase-keygen, "
                            "encrypt, verify-encrypted, or restore"
                        )
                    return
                if self.path == "/api/mcp-doctor":
                    db_path = resolve_brain_db(config, payload["db_path"])
                    self._json(mcp_doctor(
                        db_path, payload["project"], config.tool_root,
                        timeout=float(payload.get("timeout", 10)),
                    ))
                    return
                if self.path == "/api/git-hooks":
                    action = str(payload.get("action", "install")).strip().lower()
                    db_path = resolve_brain_db(config, payload["db_path"])
                    conn = _open_db(db_path)
                    try:
                        row = conn.execute(
                            "SELECT root_path FROM projects WHERE name = ?", (payload["project"],),
                        ).fetchone()
                    finally:
                        conn.close()
                    if not row or not row["root_path"]:
                        raise ValueError("selected project has no canonical repository root")
                    root = canonical_root(row["root_path"])
                    if action == "install":
                        self._json(install_git_hooks(root, db_path=db_path, project=payload["project"]))
                    elif action == "uninstall":
                        self._json(uninstall_git_hooks(root))
                    else:
                        raise ValueError("git-hooks action must be install or uninstall")
                    return
                if self.path == "/api/bootstrap":
                    from .onboarding import onboard_project

                    self._json(
                        onboard_project(
                            config.tool_root,
                            Path(payload["path"]),
                            brain_dir=config.brain_dir,
                            project=payload.get("project"),
                            target_agent=payload.get("target_agent", "universal"),
                            write_agents=payload.get("write_agents") is True,
                            embedding_provider=payload.get("embedding_provider", "hash"),
                            watcher_interval=float(payload.get("interval", 2.0)),
                            sessions_root=config.sessions_root,
                            start_sync=payload.get("start_sync", True) is True,
                            start_continuity_capture=payload.get("start_continuity_capture") is True,
                            start_universal_capture=payload.get("start_universal_capture") is True,
                            open_browser=False,
                            manage_console=False,
                        )
                    )
                    return
                self._json({"status": "error", "error": {"type": "NotFound", "message": self.path}}, status=404)
            except DestinationConfirmationRequired as exc:
                self._json(
                    {
                        "status": "error",
                        "error": {
                            "type": "DestinationConfirmationRequired",
                            "message": str(exc),
                        },
                        "preview": exc.preview,
                    },
                    status=409,
                )
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                self._json({"status": "error", "error": {"type": exc.__class__.__name__, "message": str(exc)}}, status=400)
            except PermissionError as exc:
                self._json(
                    {
                        "status": "error",
                        "error": {"type": "Forbidden", "message": str(exc)},
                    },
                    status=403,
                )
            except Exception as exc:
                self._json({"status": "error", "error": {"type": exc.__class__.__name__, "message": "request could not be completed"}}, status=500)

        def do_OPTIONS(self) -> None:
            self._json({"status": "error", "error": {"type": "MethodNotAllowed", "message": "cross-origin preflight is not supported"}}, status=405)

    return ConsoleHandler


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, *args, max_workers: int = 16, **kwargs):
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        self._worker_condition = threading.Condition()
        self._active_workers = 0
        super().__init__(*args, **kwargs)

    def server_bind(self) -> None:
        # The host is already constrained to a literal loopback address.
        # Avoid HTTPServer's reverse-DNS lookup, which can block startup.
        TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = int(self.server_address[1])

    def process_request(self, request, client_address) -> None:
        if not self._worker_slots.acquire(timeout=1.0):
            request.close()
            return
        with self._worker_condition:
            self._active_workers += 1
        try:
            super().process_request(request, client_address)
        except Exception:
            with self._worker_condition:
                self._active_workers -= 1
                self._worker_condition.notify_all()
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._worker_condition:
                self._active_workers -= 1
                self._worker_condition.notify_all()
            self._worker_slots.release()

    def wait_for_idle(self, timeout: float) -> bool:
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._worker_condition:
            while self._active_workers:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._worker_condition.wait(timeout=remaining)
        return True


def create_dashboard_server(
    tool_root: Path,
    brain_dir: Path,
    default_db: Path | None = None,
    default_project: str | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    capability_token: str | None = None,
    instance_id: str | None = None,
    sessions_root: Path | None = None,
    federation_identity_root: Path | None = None,
    federation_passphrase_file: Path | None = None,
) -> tuple[BoundedThreadingHTTPServer, ConsoleConfig, str]:
    """Bind a loopback console and return the server, config, and authorized URL."""
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("dashboard host must be loopback-only")
    preferred_port = int(port)
    if not 0 <= preferred_port <= 65_535:
        raise ValueError("dashboard port must be between 0 and 65,535")
    if (federation_identity_root is None) != (federation_passphrase_file is None):
        raise ValueError(
            "federation dashboard mutations require both identity and passphrase paths"
        )
    config_options = {
        "tool_root": tool_root.resolve(),
        "brain_dir": brain_dir.expanduser().resolve(),
        "default_db": default_db.expanduser().resolve() if default_db else None,
        "default_project": default_project,
        "instance_id": instance_id,
        "sessions_root": sessions_root.expanduser().resolve() if sessions_root else None,
        "federation_identity_root": (
            federation_identity_root.expanduser().resolve()
            if federation_identity_root else None
        ),
        "federation_passphrase_file": (
            federation_passphrase_file.expanduser().resolve()
            if federation_passphrase_file else None
        ),
    }
    if capability_token is not None:
        config_options["capability_token"] = capability_token
    config = ConsoleConfig(**config_options)
    candidates = (0,) if preferred_port == 0 else range(preferred_port, min(preferred_port + 50, 65_536))
    last_error = None
    server = None
    for candidate in candidates:
        try:
            server = BoundedThreadingHTTPServer((host, candidate), make_handler(config))
            break
        except OSError as exc:
            last_error = exc
    if server is None:
        if last_error is not None:
            raise OSError(
                f"no available dashboard port found from {preferred_port} "
                f"to {min(preferred_port + 49, 65_535)}"
            ) from last_error
        raise OSError("dashboard could not bind a loopback port")
    selected_port = int(server.server_address[1])
    return server, config, f"http://{host}:{selected_port}/#token={config.capability_token}"


def run_dashboard(
    tool_root: Path,
    brain_dir: Path,
    default_db: Path | None = None,
    default_project: str | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
    federation_identity_root: Path | None = None,
    federation_passphrase_file: Path | None = None,
) -> dict:
    server, _config, url = create_dashboard_server(
        tool_root,
        brain_dir,
        default_db=default_db,
        default_project=default_project,
        host=host,
        port=port,
        federation_identity_root=federation_identity_root,
        federation_passphrase_file=federation_passphrase_file,
    )
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    print(f"Rta-Smriti Operator Console: {url}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return {"status": "ok", "url": url}
