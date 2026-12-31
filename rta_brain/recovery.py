"""Read-only return-to-work checks. A preview is never authority to act."""
from __future__ import annotations

import math
import re
import sqlite3
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import repository
from .db import latest_checkpoint, project_binding_status
from .handoff import checkpoint_reasons

_ACTIONS = {
    "target_mismatch": "Compare the selected checkout with the target. Switch only after review and backup, or explicitly select this checkout for historical work.",
    "target_unknown": "Select a known local tag, branch or commit. No remote was contacted.",
    "target_dirty": "Review uncommitted changes before relying on this revision.",
    "index_evidence_changed": "The retrieved file changed. Refresh the correct index and check again.",
    "index_evidence_unverified": "Check the original files or narrow the search before using this answer.",
    "wrong_checkout": "Check the bound project folder before reviewing or rebinding the index.",
    "handoff_integrity": "Check the previous sealed handoff and recover from a verified backup if necessary.",
    "active_external_workflow": "Wait for the job outcome or record a verified cancellation.",
    "work_state_conflicts": "Compare the files and acceptance records. Resolve missing proof at its source and check again.",
    "incomplete_operational_coverage": "Review the uninspected scope; incomplete coverage cannot clear the handoff.",
    "no_structured_checkpoint": "Record the current objective and next action as a reviewed checkpoint.",
    "stale_checkpoint": "Compare changes since the last handoff and review a new checkpoint.",
    "unsealed_checkpoint": "Review the checkpoint before saving a new sealed version.",
    "automatic_checkpoint_needs_review": "Check the automatic draft before saving it as your own.",
    "unverified_agent_checkpoint": "Verify the agent's draft against original evidence before saving.",
    "checkpoint_required": "Review new decisions and outcomes since the checkpoint, then save a revised handoff.",
    "work_state_changed": "Compare newer work records and save a reviewed checkpoint.",
    "live_sources_not_fresh": "Refresh the correct index and repeat the check.",
    "insufficient_task_evidence": "Review original sources for this task before continuing.",
    "concurrent_change": "The project changed during review. Refresh and check again.",
    "verification_timeout": "Full verification did not finish in budget. Resume remained blocked.",
    "verification_cancelled": "Verification stopped. Check again before resuming.",
}
_PROBLEMS = {
    "file_without_ledger_entry": "File has no acceptance row. Check its origin; record the decision or leave it pending.",
    "ledger_qa_unverified": "QA evidence is missing. Verify the result before updating the record.",
    "ledger_content_unverified": "The recorded checksum could not be verified. Check the exact file that passed review.",
    "ledger_index_stale": "The ledger changed. Reindex the correct folder and repeat the review.",
    "accepted_file_missing": "Accepted file is missing. Locate the original or correct the record.",
    "file_exists_without_passed_qa": "File needs a recorded QA outcome.",
    "active_external_workflow": "Confirm the job outcome before continuing.",
    "ledger_decision_conflict": "Compare the ledger and work item decisions.",
}
_TAG = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]{1,64})?")
_SHA = re.compile(r"[0-9a-f]{7,64}")
_BRANCH = re.compile(r"branch:([A-Za-z0-9_][A-Za-z0-9._/-]{0,119})")


def next_step(reasons):
    if not reasons:
        return "Run the full check for the task before resuming."
    return next((message for code, message in _ACTIONS.items() if code in reasons),
                "Review outstanding evidence before continuing.")


def _worker_summary(database, project):
    from .capture_daemon import capture_status
    from .continuity_daemon import continuity_status
    from .watch_daemon import watcher_status

    workers = []
    for label, get_status, args in (
        ("Index changes", watcher_status, (database, project)),
        ("Preserve continuity", continuity_status, (database, project)),
        ("Process capture queue", capture_status, (database,)),
    ):
        try:
            status = get_status(*args)
        except (OSError, RuntimeError, ValueError, sqlite3.Error):
            status = {}
        state = status.get("state")
        if state not in ("starting", "running", "stopped", "stopping", "stale", "failed", "paused"):
            state = "unknown"
        row = {"purpose": label, "state": state}
        for key in ("last_cycle_cpu_seconds", "queue_depth", "cpu_budget_fraction"):
            value = status.get(key)
            if type(value) in (int, float) and 0 <= value < 1e12 and math.isfinite(value):
                row[key] = value
        workers.append(row)
    return workers


def revision_scope(conn, project, target=None, *, check_dirty=False):
    """Resolve only local refs. A comparison with a tracking ref is not a remote freshness claim."""
    row = conn.execute("SELECT root_path FROM projects WHERE name=?", (project,)).fetchone()
    root = Path(row["root_path"]) if row and row["root_path"] else None
    mode = "tracking" if target is None else "explicit"
    head = expected = None

    def result(state):
        return {"state": state, "basis": mode, "checkout": head, "target": expected,
                "blocked": state.startswith("target_"), "remote_checked": False}

    if target is not None and (not isinstance(target, str) or len(target) > 128):
        raise ValueError("invalid recovery target")
    if root is None or not root.is_dir():
        return result("target_unknown" if target is not None else "local_only")
    state = repository.repository_state(root, include_worktree=check_dirty)
    if not state["is_git_repo"]:
        return result("local_only" if target is None or target == "checkout" else "target_unknown")
    head = state.get("head")
    if not head and target is None and not conn.execute(
        "SELECT 1 FROM repo_manifests m JOIN projects p ON p.id=m.project_id WHERE p.name=?", (project,)
    ).fetchone():
        # A new repository can have a reviewed handoff but no first commit or file index.
        return result("local_only")
    if not head or not re.fullmatch("[0-9a-f]{12}", head):
        return result("target_unknown")
    if target == "checkout":
        mode = "checkout"
        expected = head
        return result("local_only")
    if target is None:
        ref = "@{upstream}"
    elif _TAG.fullmatch(target) and ".." not in target:
        ref = "refs/tags/" + target
    elif _SHA.fullmatch(target):
        ref = target
    elif _BRANCH.fullmatch(target) and ".." not in target and "//" not in target:
        ref = "refs/heads/" + target.removeprefix("branch:")
    else:
        return result("target_unknown")
    resolved = repository.run_git_inspection(
        root, "rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}",
        max_output_bytes=4096,
    )
    if resolved is None:
        return result("target_unknown")
    if resolved.returncode:
        if target is None and (resolved.returncode == 1 and not resolved.stderr
                               or "no upstream configured" in resolved.stderr
                               or "does not point to a branch" in resolved.stderr):
            return result("local_only")
        return result("target_unknown")
    oid = resolved.stdout.strip()
    if not re.fullmatch("[0-9a-f]{40}(?:[0-9a-f]{24})?", oid):
        return result("target_unknown")
    expected = oid[:12]
    if expected != head:
        return result("target_mismatch")
    if check_dirty and state["dirty_files"] != 0:
        return result("target_dirty" if state["dirty_files"] else "target_unknown")
    return result("matched")


def _check_selected_files(conn, project, hits):
    """Verify only visible indexed file hits, never transcript or memory paths."""
    from .ingest import read_text, sha256_text
    from .source_lens import _safe_path

    if not hits:
        return None
    if len(hits) > 50 or not project_binding_status(conn, project, initialize_schema=False)["ready"]:
        return "index_evidence_unverified"
    checked = set()
    for hit in hits:
        row = conn.execute(
            "SELECT s.id, s.kind, s.title, s.hash, s.path, p.root_path FROM chunks c "
            "JOIN sources s ON c.source_id=s.id JOIN projects p ON p.id=s.project_id "
            "WHERE c.id=? AND p.name=?", (hit.get("id"), project),
        ).fetchone()
        if not row or row["hash"] != hit.get("source_hash"):
            return "index_evidence_changed"
        if row["kind"] != "file" or row["id"] in checked:
            continue
        if len(checked) >= 8 or not _safe_path(row["title"]) or not row["root_path"]:
            return "index_evidence_unverified"
        root = Path(row["root_path"])
        path = root / row["title"]
        if not row["path"] or path != Path(row["path"]):
            return "index_evidence_unverified"
        text = read_text(path, root=root, max_bytes=512_000, strict_utf8=True)
        if text is None:
            return "index_evidence_unverified"
        if sha256_text(text) != row["hash"]:
            return "index_evidence_changed"
        checked.add(row["id"])
    return None


def scope_search(conn, project, payload, target=None, *, public=False):
    """Apply after privacy filtering. Keep authorized hits separate from task qualification."""
    if not project:
        if target is not None:
            raise ValueError("a target requires one project")
        return payload
    scope = ({"state": "target_unknown" if target is not None else "local_only",
              "blocked": target is not None} if public else revision_scope(conn, project, target))
    retrieval = payload["retrieval"]
    retrieval["scope"] = scope
    reason = scope["state"] if scope["blocked"] else None
    if scope["state"] == "matched":
        reason = _check_selected_files(conn, project, payload.get("chunks"))
    if reason:
        retrieval["relevance"] = {**retrieval["relevance"], "state": "insufficient",
                                  "reason": reason}
    return payload


def recovery_review(conn, project, *, target=None, active_root=None, reconcile=False, local=False):
    """Cheap by default. Reconciliation is opt-in; neither mode performs a DB integrity walk."""
    from .continuity import reconcile_work_items

    if not conn.execute("PRAGMA query_only").fetchone()[0]:
        raise ValueError("recovery review requires a query-only connection")
    before = conn.execute("PRAGMA data_version").fetchone()[0]
    checkpoint = latest_checkpoint(conn, project, initialize_schema=False)
    binding = project_binding_status(conn, project, active_root, initialize_schema=False)
    scope = revision_scope(conn, project, target, check_dirty=reconcile) if binding["ready"] else {
        "state": "wrong_checkout", "blocked": True,
    }
    reasons = [scope["state"]] if scope["blocked"] else []
    reasons.extend(checkpoint_reasons(conn, project, checkpoint))
    if checkpoint and checkpoint["source"] == "continuity-daemon":
        reasons.append("automatic_checkpoint_needs_review")
    if checkpoint and checkpoint["source"] == "agent":
        reasons.append("unverified_agent_checkpoint")
    issues = []
    coverage = None
    if reconcile and binding["ready"]:
        review = reconcile_work_items(conn, project, initialize_schema=False)
        issues = review["conflicts"]
        coverage = {key: value for key, value in review["coverage"].items()
                    if key in {"complete", "files", "accepted", "registered"}}
        if not coverage.get("complete"):
            reasons.append("incomplete_operational_coverage")
        if issues:
            reasons.append("work_state_conflicts")
    if conn.execute("PRAGMA data_version").fetchone()[0] != before:
        reasons.append("concurrent_change")
    result = {
        "status": "blocked" if reasons else "preliminary", "safe_to_resume": False if reasons else None,
        "can_search": bool(binding["ready"]), "can_act": False, "verification": "not_run",
        "scope": scope, "checkpoint_version": checkpoint["version"] if checkpoint else 0,
        "reasons": reasons, "next_action": next_step(reasons), "coverage": coverage,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "problems": dict(Counter(item["type"] for item in issues)),
    }
    if local:
        from .passport import _relative_title
        from .privacy import redact_sensitive_data

        result["binding"] = binding["state"]
        if binding["repository_match"] and binding["state"] in {"wrong_root", "wrong_checkout"}:
            result["rebind_plan"] = [
                "Confirm the intended folder and stop managed workers.",
                "Run root-rebind with a new --backup path. It verifies the backup before reindexing.",
                "Recheck the binding and handoff, then restart only previously selected services.",
                "If validation fails, retain both copies and restore from the verified backup.",
            ]
        result["database_bytes"] = conn.execute("PRAGMA page_size").fetchone()[0] * conn.execute(
            "PRAGMA page_count").fetchone()[0]
        if reconcile:
            db = next((row[2] for row in conn.execute("PRAGMA database_list") if row[1] == "main"), None)
            result["workers"] = _worker_summary(Path(db), project) if db else []
        result["items"] = [{
            "type": item["type"],
            "path": redact_sensitive_data(_relative_title(item.get("path")))[0] if item.get("path") else None,
            "action": _PROBLEMS.get(item["type"], "Check the underlying record and its evidence."),
        } for item in issues[:40]]
        result["remaining"] = max(0, len(issues) - 40)
        result["draft"] = {
            "objective": (checkpoint or {}).get("objective") or "Review the current project",
            "next_action": result["next_action"],
            "remaining_gaps": "\n".join(filter(None, [
                (checkpoint or {}).get("remaining_gaps"), "Review: " + "; ".join(
                    code.replace("_", " ") for code in reasons),
            ])),
            "verified_evidence": (checkpoint or {}).get("verified_evidence", ""),
            "prohibited_repetition": (checkpoint or {}).get("prohibited_repetition", ""),
        } if reasons else None
    else:
        result["scope"] = {"state": scope["state"], "blocked": scope["blocked"]}
    return result


def interrupted_verification(reason):
    return {"status": "blocked", "reasons": [reason], "can_act": False,
            "safe_to_resume": False, "next_action": _ACTIONS[reason]}


def bounded_resume(conn, project, task, *, seconds=15, target=None, active_root=None, deep=False,
                   cancelled=lambda: False):
    """Use a dedicated reader. Bound SQLite work and discard any result returned late."""
    from .continuity import resume_task

    if type(seconds) is not int or not 1 <= seconds <= 120:
        raise ValueError("verification budget must be 1 to 120 seconds")
    if not isinstance(task, str) or not task.strip() or len(task) > 4000:
        raise ValueError("a task of 1 to 4000 characters is required")
    deadline = time.monotonic() + seconds
    from .worker_budget import WorkerBudget

    def stopped():
        return cancelled() or time.monotonic() >= deadline

    budget = WorkerBudget(cpu_fraction=0.25, cancelled=stopped)
    conn.set_progress_handler(budget.sqlite_progress, 4000)
    try:
        if not stopped():
            result = resume_task(conn, project, task, active_root=active_root, deep=deep, target=target)
            if not stopped():
                return result
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) != sqlite3.SQLITE_INTERRUPT or not stopped():
            raise
    finally:
        conn.set_progress_handler(None, 0)
    return interrupted_verification("verification_cancelled" if cancelled() else "verification_timeout")
