import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from rta_brain import continuity, db, mcp_server
from rta_brain.context import build_continuation_prompt


class VerifiedContinuityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        self.root.mkdir()
        self.database = Path(tmp.name) / "demo.sqlite"
        self.conn = db.connect(self.database)
        self.addCleanup(self.conn.close)
        db.init_project(self.conn, "demo", str(self.root))
        continuity.init_continuity_schema(self.conn)

    def checkpoint(self, **kw):
        return db.save_checkpoint(self.conn, "demo", "Review export", **kw)["checkpoint"]

    def readiness(self):
        return continuity.operational_readiness(self.conn, "demo", read_only=True)

    def ledger(self):
        self.folder = self.root / "assets" / "batch" / "accepted"
        self.folder.mkdir(parents=True)
        (self.folder / "a.mp4").write_bytes(b"sample")
        self.sheet = self.root / "content" / "batch" / "accepted-assets.md"
        self.sheet.parent.mkdir(parents=True)
        self.sheet.write_text(
            "| Source | Path | Tech QA | Frame QA | Decision |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| A | " + chr(96) + "assets/batch/accepted/a.mp4" + chr(96) + " | pass | pass | accepted |\n"
            "| B | n/a | fail | fail | deferred |\n", encoding="utf8")
        db.ingest_repo(self.conn, self.root, project="demo")

    def test_private_hits_cannot_supply_missing_anchors(self):
        payload = {"query": "ZX19", "chunks": [
            {"text": "ZX19", "privacy_class": "restricted"},
            {"text": "other", "privacy_class": "internal"},
        ], "retrieval": {"relevance": {"state": "sufficient"}}}
        for count in (2, 1):
            payload["chunks"] = payload["chunks"][:count]
            safe = mcp_server._filter_search_payload(
                self.conn, payload, project="demo", requested_ceiling="internal",
                effective_ceiling="internal", maximum_ceiling="internal", request_limited=False)
            self.assertEqual(safe["retrieval"]["relevance"]["state"], "insufficient")
            self.assertEqual(len(safe["chunks"]), count - 1)

    def test_unregistered_nested_file_blocks_with_no_work_items(self):
        self.ledger()
        self.checkpoint()
        self.assertTrue(self.readiness()["manual_continuation_ready"])
        extra = self.folder / "shorts" / "x.mp4"
        extra.parent.mkdir()
        extra.write_bytes(b"unreviewed")
        with closing(db.connect_readonly(self.database)) as reader:
            result = continuity.operational_readiness(reader, "demo", read_only=True)
            self.assertFalse(result["manual_continuation_ready"])
            self.assertEqual(result["coverage"]["files"], 2)
            self.assertEqual(result["coverage"]["accepted"], 1)
            self.assertEqual(result["work_state_conflicts"][0]["type"], "file_without_ledger_entry")
            self.assertEqual(reader.total_changes, 0)
        extra.unlink()
        (self.folder / "a.mp4").unlink()
        self.assertIn("accepted_file_missing", {v["type"] for v in self.readiness()["work_state_conflicts"]})

    def test_coverage_fails_closed_on_stale_malformed_or_escaping_ledger(self):
        self.ledger()
        self.checkpoint()
        for text in ("not a ledger", self.sheet.read_text().replace("assets/batch", "../foreign")):
            self.sheet.write_text(text, encoding="utf8")
            self.assertIn("incomplete_operational_coverage", self.readiness()["reasons"])
        self.sheet.unlink()
        self.assertIn("incomplete_operational_coverage", self.readiness()["reasons"])

    def test_checkpoint_behind_index_and_age(self):
        self.checkpoint()
        self.ledger()
        self.conn.execute("UPDATE sources SET updated_at = '2030-01-01T00:00:00+00:00'")
        self.assertIn("stale_checkpoint", self.readiness()["reasons"])
        self.assertIn("stale_checkpoint", build_continuation_prompt(self.conn, "demo"))
        self.conn.execute("DELETE FROM sources")
        self.conn.execute("UPDATE checkpoints SET updated_at = '2020-01-01T00:00:00+00:00'")
        self.assertIn("stale_checkpoint", self.readiness()["reasons"])

    def test_authority_is_intent_sensitive(self):
        self.ledger()
        (self.root / "plan.md").write_text("accepted assets " * 30)
        db.ingest_repo(self.conn, self.root, project="demo")
        result = db.search(self.conn, "accepted assets", project="demo", record_recall=False)
        self.assertTrue(result["chunks"][0]["path"].endswith("accepted-assets.md"))

    def test_transitions_checkpoint_replay_and_rollback(self):
        self.checkpoint()
        record = dict(kind="approval", subject="release", state="approved", actor="reviewer",
                      scope="preview", cursor="1", session="trial", observed_at=db.now_iso())
        saved = continuity.record_transition(self.conn, "demo", **record)
        self.assertEqual(saved["version"], 2)
        from rta_brain.handoff import recover_handoff
        snapshot = recover_handoff(self.conn, "demo", expected_digest=saved["handoff_digest"])
        self.assertEqual(snapshot["work_state"][0]["observation"]["scope"], "preview")
        self.assertEqual(snapshot["work_state"][0]["observation"]["actor"], "reviewer")
        self.assertFalse(saved["authorization_granted"])
        self.assertFalse(continuity.record_transition(self.conn, "demo", **record)["inserted"])
        with self.assertRaises(ValueError):
            continuity.record_transition(self.conn, "demo", **{**record, "scope": "different"})
        with patch("rta_brain.db.save_checkpoint", side_effect=ValueError("interrupted")):
            with self.assertRaisesRegex(ValueError, "interrupted"):
                continuity.record_transition(self.conn, "demo", **{**record, "cursor": "2", "state": "denied"})
        self.assertEqual(self.conn.execute("SELECT decision FROM work_items").fetchone()[0], "approved")
        self.assertEqual(self.conn.execute("SELECT count(*) FROM session_events").fetchone()[0], 1)
        self.assertEqual(db.latest_checkpoint(self.conn, "demo")["version"], 2)
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE session_events SET payload_json='{}'")

    def test_adapters_do_not_trust_claimed_success(self):
        self.checkpoint()
        def change(kind, state, cursor, **kw):
            return continuity.record_transition(self.conn, "demo", kind=kind, state=state, subject="export",
                                                actor="adapter", scope="preview", session="test", cursor=cursor,
                                                observed_at=kw.pop("when", db.now_iso()), **kw)
        change("job", "running", "1")
        self.assertIn("active_external_workflow", self.readiness()["reasons"])
        change("job", "completed", "2")
        self.assertFalse(self.readiness()["manual_continuation_ready"])
        artifact = self.root / "output.mp4"
        artifact.write_bytes(b"result")
        proof = {"path": "output.mp4", "sha256": hashlib.sha256(b"result").hexdigest()}
        change("job", "completed", "3", **proof)
        self.assertEqual(change("render", "completed", "4", **proof)["evidence_conflict"],
                         "render_settings_unverified")
        with patch("rta_brain.observations.probe_render", return_value={"width": 720, "height": 1280}):
            change("render", "completed", "4a", **proof, expected={"width": 720, "height": 1280},
                   ffprobe=Path("test-only"))
        change("browser", "observed", "5", expected={"ratio": "9:16"}, observed={"ratio": "16:9"})
        self.assertFalse(self.readiness()["manual_continuation_ready"])
        change("browser", "observed", "6", expected={"ratio": "9:16"}, observed={"ratio": "9:16"})
        self.assertTrue(self.readiness()["manual_continuation_ready"])
        artifact.write_bytes(b"wrong!")
        self.assertFalse(self.readiness()["manual_continuation_ready"])
        with self.assertRaises(ValueError):
            change("browser", "observed", "7", expected={"cookie": "secret"}, observed={"cookie": "secret"})

    def test_sealed_recovery_is_read_only_versioned_and_checked(self):
        from rta_brain.handoff import recover_handoff
        self.checkpoint(next_action="Review")
        first = recover_handoff(self.conn, "demo")
        self.checkpoint(next_action="Export")
        older = recover_handoff(self.conn, "demo", version=1, expected_digest=first["digest"])
        self.assertTrue(older["historical"])
        self.assertEqual(older["checkpoint"]["next_action"], "Review")
        with self.assertRaises(ValueError):
            recover_handoff(self.conn, "demo", expected_digest=first["digest"])
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("DELETE FROM operational_handoffs")
        self.conn.execute("UPDATE checkpoints SET next_action='altered' WHERE version=2")
        self.assertIn("handoff_integrity", self.readiness()["reasons"])
        with self.assertRaises(ValueError):
            recover_handoff(self.conn, "demo")

    def test_cli_resume_reconcile_recovery_and_stdin(self):
        from rta_brain import cli

        def call(*args, stdin="", status=0):
            with patch("sys.stdout", new_callable=io.StringIO) as out, patch("sys.stdin", io.StringIO(stdin)):
                code = cli.main([*args, "--db", str(self.database), "--project", "demo", "--json"])
            self.assertEqual(code, status)
            return json.loads(out.getvalue())

        self.ledger()
        self.checkpoint()
        with patch.object(cli, "connect", side_effect=AssertionError("write bootstrap")):
            self.assertEqual(call("reconcile", "--ledger", "content/batch/accepted-assets.md")["coverage"]["files"], 1)
            self.assertEqual(call("handoff", "verify")["status"], "verified")
            self.assertEqual(call("handoff", "recover")["checkpoint"]["objective"], "Review export")
            resume = call("resume", "accepted assets", "--deep")
            self.assertTrue(resume["safe_to_resume"])
            self.assertIn("accepted-assets.md", resume["context_pack"])
        change = dict(session="demo", cursor="1", subject="job", actor="adapter", scope="preview",
                      kind="tool", state="succeeded", exit_code=1, observed_at=db.now_iso())
        self.assertEqual(call("transition", stdin=json.dumps(change))["evidence_conflict"], "tool_outcome_unverified")
        self.assertFalse(call("resume", "accepted assets", status=2)["safe_to_resume"])

    def test_expired_settings_and_unverified_agent_cannot_unlock_scope(self):
        self.checkpoint()
        fields = dict(session="demo", subject="preview", actor="adapter", scope="local", kind="browser",
                      state="observed", expected={"width": 1280}, observed={"width": 1280})
        earlier = datetime.now(timezone.utc) - timedelta(hours=1)
        continuity.record_transition(self.conn, "demo", cursor="1", observed_at=earlier.isoformat(), **fields)
        self.assertEqual(self.readiness()["work_state_conflicts"][0]["type"], "stale_browser_observation")
        with self.assertRaises(ValueError):
            continuity.record_transition(self.conn, "demo", cursor="2",
                                         observed_at=(earlier - timedelta(minutes=1)).isoformat(), **fields)
        self.checkpoint(source="agent")
        with self.assertRaises(ValueError):
            continuity.record_transition(self.conn, "demo", cursor="3", observed_at=db.now_iso(), **fields)
        self.assertIn("unverified_agent_checkpoint", self.readiness()["reasons"])

    def test_state_changes_refresh_automatically_but_not_stale_or_raw_events(self):
        self.checkpoint()
        for _ in range(2):
            continuity.upsert_work_item(self.conn, "demo", "asset", "item", decision="accepted", qa_state="passed")
        self.assertEqual(db.latest_checkpoint(self.conn, "demo")["version"], 2)
        continuity.append_event(self.conn, "demo", "trial", "raw", "decision", {"text": "not an approval"})
        self.assertIn("checkpoint_required", self.readiness()["reasons"])
        continuity.upsert_work_item(self.conn, "demo", "asset", "item", decision="blocked")
        self.assertEqual(db.latest_checkpoint(self.conn, "demo")["version"], 2)
        self.assertFalse(self.readiness()["manual_continuation_ready"])

    def test_missing_scope_never_passes_empty_and_privacy_does_not_expose_paths(self):
        self.ledger()
        self.checkpoint()
        result = continuity.reconcile_work_items(self.conn, "demo", ledger="missing/accepted-assets.md")
        self.assertFalse(result["coverage"]["complete"])
        (self.folder / "private-file.mp4").write_bytes(b"unverified")
        server = mcp_server.RtaBrainMcpServer(self.database, "demo")
        for tool in ("brain_reconcile", "brain_operational_readiness"):
            output = server.call_tool(tool, {})["structuredContent"]
            self.assertNotIn("private-file", json.dumps(output))
            self.assertIn("file_without_ledger_entry", json.dumps(output))

    def test_legacy_ledger_is_reconciled_without_inferring_qa_from_dimensions(self):
        self.ledger()
        self.sheet.write_text(
            "| Asset | Manifest state | Source | Technical check | Acceptance decision |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| assets/batch/accepted/a.mp4 | final | camera | 1280x720 | Accepted. |\n")
        db.ingest_repo(self.conn, self.root, project="demo", force=True)
        result = continuity.reconcile_work_items(self.conn, "demo")
        self.assertEqual(result["coverage"]["accepted"], 1)
        self.assertEqual([x["type"] for x in result["conflicts"]], ["ledger_qa_unverified"])

    def test_unindexed_scope_and_bound_overflow_are_not_silent(self):
        self.checkpoint()
        (self.root / "accepted").mkdir()
        self.assertIn("incomplete_operational_coverage", self.readiness()["reasons"])
        (self.root / "accepted").rmdir()
        self.ledger()
        with patch("rta_brain.operational_ledger.MAX_ENTRIES", 1):
            self.assertIn("incomplete_operational_coverage", self.readiness()["reasons"])

    def test_seal_failure_rolls_back_checkpoint_and_fence(self):
        with patch("rta_brain.handoff.seal_checkpoint", side_effect=ValueError("failed seal")):
            with self.assertRaisesRegex(ValueError, "failed seal"):
                self.checkpoint()
        for table in ("checkpoints", "checkpoint_capture_fences"):
            self.assertEqual(self.conn.execute("SELECT count(*) FROM " + table).fetchone()[0], 0)

    def test_ledger_not_crowded_out_by_plans_and_private_eval_has_no_text(self):
        from rta_brain.diagnostics import evaluate_operational_recall
        self.ledger()
        for i in range(10):
            (self.root / f"plan-{i}.md").write_text(("accepted assets " * 20) + str(i))
        db.ingest_repo(self.conn, self.root, project="demo")
        cases = [{"query": "accepted assets", "path": "content/batch/accepted-assets.md"},
                 {"query": "absentKey451", "abstain": True}]
        with closing(db.connect_readonly(self.database)) as conn:
            scores = evaluate_operational_recall(conn, "demo", cases, limit=1)
            self.assertEqual(scores["passed"], 2)
            self.assertFalse(any(token in json.dumps(scores) for token in ("accepted", "absentKey451")))
            self.assertEqual(conn.total_changes, 0)
            with self.assertRaises(ValueError):
                evaluate_operational_recall(conn, "demo", [])

    def test_bridge_withholds_checkpoint_on_new_file_conflict(self):
        from rta_brain.continuity_bridge import preview_bridge, StaleHandoffError
        self.ledger()
        self.checkpoint()
        selection = {"checkpoint_fields": ["objective"]}
        self.assertTrue(preview_bridge(self.database, "demo", self.root, "codex", selection)["context"])
        (self.folder / "unreviewed.mov").write_bytes(b"unreviewed")
        with self.assertRaises(StaleHandoffError):
            preview_bridge(self.database, "demo", self.root, "codex", selection)
        self.assertIn("work_state_conflicts", build_continuation_prompt(self.conn, "demo"))

    def test_registration_created_before_checkpoint_seal_is_required(self):
        self.checkpoint()
        continuity.append_event(self.conn, "demo", "trial", "1", "tool", {"exit_code": 0})
        self.assertIn("checkpoint_required", self.readiness()["reasons"])
        self.checkpoint()
        self.assertTrue(self.readiness()["manual_continuation_ready"])

    def test_no_false_coverage_on_pending_work_or_failed_database(self):
        self.checkpoint()
        continuity.upsert_work_item(self.conn, "demo", "asset", "sample", decision="pending")
        self.assertFalse(self.readiness()["manual_continuation_ready"])
        failed = continuity.operational_readiness(self.conn, "demo", database_quick_check="failed")
        self.assertFalse(failed["database_healthy"])

    def test_new_registered_work_does_not_lose_prior_handoff(self):
        from rta_brain.handoff import recover_handoff
        self.checkpoint()
        continuity.upsert_work_item(self.conn, "demo", "asset", "clip", attempt_count=1,
                                    decision="pending", next_action="Review")
        continuity.upsert_work_item(self.conn, "demo", "asset", "clip", attempt_count=2,
                                    decision="rejected", next_action="Repeat")
        prior = recover_handoff(self.conn, "demo", version=2)
        self.assertEqual(prior["work_state"][0]["attempt_count"], 1)
        self.assertTrue(prior["historical"])
        self.assertEqual(recover_handoff(self.conn, "demo")["work_state"][0]["attempt_count"], 2)

    def test_failed_render_probe_cannot_replace_earlier_state(self):
        self.checkpoint()
        with self.assertRaises(ValueError):
            continuity.record_transition(
                self.conn, "demo", session="op", cursor="1", kind="render", subject="clip",
                actor="operator", scope="trial", state="completed", observed_at=db.now_iso(),
                path="../other.mp4", sha256="a" * 64, expected={"width": 1, "height": 1},
                ffprobe=Path("not_trusted"))
        self.assertEqual(db.latest_checkpoint(self.conn, "demo")["version"], 1)

    def test_tight_query_budget_prioritizes_ledger_over_unverified_memory(self):
        from rta_brain.context import build_context_pack
        self.ledger()
        db.remember(self.conn, "accepted assets: tentative notes", project="demo")
        pack = build_context_pack(self.conn, "accepted assets", project="demo", max_tokens=600)
        self.assertIn("accepted-assets.md", pack)
        self.assertLess(pack.index("accepted-assets.md"), pack.index("Must-Know Memories"))

    def test_accepted_path_cannot_override_rejected_task(self):
        self.ledger()
        self.checkpoint()
        continuity.upsert_work_item(self.conn, "demo", "asset", "a", decision="rejected", qa_state="passed",
                                    local_path="assets/batch/accepted/a.mp4")
        result = self.readiness()
        self.assertIn("ledger_decision_conflict", [item["type"] for item in result["work_state_conflicts"]])

    def test_auto_checkpoint_with_no_review_cannot_grant_manual_readiness(self):
        self.checkpoint(source="continuity-daemon", trigger="turn_aborted")
        self.assertIn("automatic_checkpoint_needs_review", self.readiness()["reasons"])
        self.checkpoint()
        self.assertTrue(self.readiness()["manual_continuation_ready"])
