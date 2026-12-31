"""Local evidence adapters. Observations can block continuation, never grant permissions."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from .ingest import _open_verified_descriptor
from .operational_ledger import checked_path

MAX_PROOF_BYTES = 16 * 1024 * 1024
WORKFLOW = {"queued", "running", "completed", "failed", "cancelled"}
STATES = {
    "approval": {"pending", "approved", "denied", "revoked"},
    "decision": {"pending", "accepted", "rejected", "superseded"},
    "tool": {"succeeded", "failed", "running"},
    "job": WORKFLOW, "render": WORKFLOW, "export": WORKFLOW,
    "browser": {"observed", "closed"},
    "blocker": {"open", "resolved"},
}
SETTINGS = {"ratio", "width", "height", "fps", "format", "quality", "mode", "duration", "resolution"}


def observed_time(value):
    if not isinstance(value, str):
        raise ValueError("missing observation time")
    stamp = datetime.fromisoformat(value)
    if not stamp.tzinfo or stamp > datetime.now(timezone.utc) + timedelta(minutes=1):
        raise ValueError("invalid observation time")
    return stamp.astimezone(timezone.utc)


def _settings(values):
    if not isinstance(values, dict) or not values or not set(values) <= SETTINGS:
        raise ValueError("expected allowlisted effective settings only")
    for value in values.values():
        if type(value) not in (int, str) or not re.fullmatch(r"[\w.:-]{1,40}", str(value)):
            raise ValueError("invalid observation value")
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def observation(kind, subject, state, actor, scope, observed_at, *, path=None, sha256=None,
                exit_code=None, expected=None, observed=None):
    for field in (kind, subject, state, actor, scope):
        if not isinstance(field, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}", field):
            raise ValueError("expected a short non-sensitive identifier")
    if kind not in STATES or state not in STATES[kind]:
        raise ValueError("unsupported transition")
    record = {"format": 1, "kind": kind, "subject": subject, "state": state, "actor": actor,
              "scope": scope, "observed_at": observed_time(observed_at).isoformat()}
    if path is not None or sha256 is not None:
        if (kind not in {"job", "render", "export", "tool"} or not isinstance(path, str)
                or len(path) > 512 or Path(path).anchor or not path or ".." in Path(path).parts
                or not isinstance(sha256, str) or not re.fullmatch("[0-9a-f]{64}", sha256)):
            raise ValueError("expected relative artifact path and SHA-256")
        record.update(path=path, sha256=sha256)
    if exit_code is not None:
        if kind != "tool" or type(exit_code) is not int:
            raise ValueError("expected integer tool exit code")
        record["exit_code"] = exit_code
    if expected is not None or observed is not None:
        if kind not in {"browser", "render"}:
            raise ValueError("settings not applicable")
        record["expected_digest"] = _settings(expected)
        if observed is not None:
            record["observed_digest"] = _settings(observed)
    return record


def probe_render(root, path, sha256, executable):
    """Probe only explicit operator-selected MP4 bytes, never a URL or a shell."""
    executable = Path(executable)
    if (not executable.is_absolute() or executable.name.lower() not in {"ffprobe", "ffprobe.exe"}
            or not executable.is_file() or executable.resolve().is_relative_to(root.resolve())):
        raise ValueError("select a trusted absolute ffprobe binary outside the project")
    candidate = checked_path(root, path)
    info = candidate.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= MAX_PROOF_BYTES:
        raise ValueError("unsupported render input")
    with os.fdopen(_open_verified_descriptor(root, candidate), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("render changed during verification")
        data = stream.read(MAX_PROOF_BYTES + 1)
    if len(data) != info.st_size or hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError("render digest mismatch")
    try:
        result = subprocess.run(
            [str(executable), "-v", "error", "-max_alloc", "67108864", "-threads", "1",
             "-protocol_whitelist", "pipe", "-f", "mov", "-i", "pipe:0", "-select_streams", "v:0",
             "-show_entries", "stream=width,height", "-of", "json"],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True,
            cwd=executable.parent, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            env={k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR") if k in os.environ},
        )
        video = json.loads(result.stdout)["streams"][0]
        return {k: int(video[k]) for k in ("width", "height")}
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError, IndexError) as exc:
        raise ValueError("render dimensions could not be verified") from exc


def proof_matches(root, record, budget):
    path = checked_path(root, record["path"])
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= min(MAX_PROOF_BYTES, budget[0])):
        return False
    budget[0] -= before.st_size
    digest = hashlib.sha256()
    with os.fdopen(_open_verified_descriptor(root, path), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened) or opened.st_nlink != 1:
            return False
        remaining = before.st_size
        while remaining:
            block = stream.read(min(remaining, 65536))
            if not block:
                return False
            digest.update(block)
            remaining -= len(block)
        after = os.fstat(stream.fileno())
    return (after.st_size == before.st_size and after.st_mtime_ns == before.st_mtime_ns
            and os.path.samestat(after, checked_path(root, path).lstat())
            and digest.hexdigest() == record["sha256"])


def conflict(root, record, budget):
    kind, state = record["kind"], record["state"]
    if kind not in STATES or state not in STATES[kind]:
        return "invalid_operational_evidence"
    if state in {"queued", "running"}:
        return "active_external_workflow"
    if state in {"pending", "open", "denied", "revoked", "failed"}:
        return "unresolved_transition"
    if kind == "browser" and state == "observed":
        if datetime.now(timezone.utc) - observed_time(record["observed_at"]) > timedelta(minutes=15):
            return "stale_browser_observation"
        if not record.get("expected_digest"):
            return "browser_settings_unverified"
    if record.get("expected_digest") != record.get("observed_digest"):
        return "effective_settings_mismatch"
    if kind == "tool" and state == "succeeded" and record.get("exit_code") != 0:
        return "tool_outcome_unverified"
    if state == "completed" and "path" not in record:
        return "missing_output_proof"
    if kind == "render" and state == "completed" and not record.get("dimensions_probed"):
        return "render_settings_unverified"
    if "path" in record:
        try:
            if not proof_matches(root, record, budget):
                return "output_unverified"
        except (ValueError, OSError, RuntimeError):
            return "output_unverified"
    return None
