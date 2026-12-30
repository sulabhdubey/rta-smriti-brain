import json
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from rta_brain import continuity, db, mcp_server
from rta_brain.context import build_context_pack
from rta_brain.recovery import bounded_resume, recovery_review, revision_scope, scope_search


class RecoveryTests(unittest.TestCase):
    def test_automatic_parser_never_fetches_an_uncached_grammar(self):
        from rta_brain.parsers import ParserRegistry
        registry = ParserRegistry()
        adapter = registry._parsers["tree-sitter"]
        with patch.object(adapter, "_local_languages", frozenset()), patch.object(
            adapter, "_get_parser", side_effect=AssertionError("must not request a grammar")
        ):
            result = registry.parse(Path("service.py"), "def serve(): pass", parser_name="auto")
        self.assertEqual(result.parser, "auto:regex")
        self.assertIn("serve", result.symbols)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        self.root.mkdir()
        self.db = Path(tmp.name) / "demo.sqlite"

    def index(self):
        with closing(db.connect(self.db)) as conn:
            db.init_project(conn, "demo", str(self.root))
            continuity.init_continuity_schema(conn)
            db.ingest_repo(conn, self.root, project="demo")
            db.save_checkpoint(conn, "demo", "Check new assets", source="operator")
        self.reader = db.connect_readonly(self.db)
        self.addCleanup(self.reader.close)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), "-c", "user.name=Test",
                                        "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
                                        *args], text=True).strip()

    def old_checkout(self):
        self.git("init", "-b", "main")
        doc = self.root / "README.md"
        doc.write_text("Recovery protocol for accepted assets.", encoding="utf8")
        self.git("add", "README.md")
        self.git("commit", "-m", "old")
        self.git("tag", "v1.0.0-alpha.1")
        self.git("switch", "-c", "published")
        doc.write_text("Recovery protocol for accepted assets and inspections.", encoding="utf8")
        self.git("commit", "-am", "new")
        self.git("tag", "v1.0.0-alpha.2")
        self.git("switch", "main")
        self.git("branch", "--set-upstream-to=published")
        self.index()

    def test_index_fresh_but_wrong_target(self):
        self.old_checkout()
        self.assertEqual(db.stale_check(self.reader, "demo")["state"], "fresh")
        result = scope_search(self.reader, "demo", db.search(self.reader, "Recovery protocol",
                                                            project="demo", record_recall=False))
        self.assertEqual(result["retrieval"]["relevance"]["state"], "insufficient")
        self.assertTrue(result["chunks"], "authorized historical leads remain available")
        self.assertEqual(result["retrieval"]["scope"]["state"], "target_mismatch")
        from rta_brain.continuity_bridge import StaleHandoffError, preview_bridge
        with self.assertRaises(StaleHandoffError):
            preview_bridge(self.db, "demo", self.root, "codex", {"checkpoint_fields": ["objective"]})
        self.assertIn("target_mismatch", continuity.operational_readiness(
            self.reader, "demo", read_only=True)["reasons"])
        text = build_context_pack(self.reader, "Recovery protocol", project="demo")
        self.assertIn("target_mismatch", text)
        self.assertNotIn("for accepted assets", text)
        for target in ("v1.0.0-alpha.1", "checkout", "branch:main"):
            with self.subTest(target=target):
                self.assertFalse(revision_scope(self.reader, "demo", target)["blocked"])
        for target in ("v1.0.0-alpha.2", "unknown", "branch:published"):
            self.assertTrue(revision_scope(self.reader, "demo", target)["blocked"])
        self.assertIn("target_mismatch", continuity.resume_task(
            self.reader, "demo", "Recovery protocol")["reasons"])
        server = mcp_server.RtaBrainMcpServer(self.db, "demo")
        status = server.call_tool("brain_operational_readiness", {"mode": "preview"})["structuredContent"]
        self.assertIn("target_mismatch", status["reasons"])
        self.assertNotIn("draft", status)
        self.assertNotIn("checkout", status["scope"])
        hits = server.call_tool("brain_search", {"query": "Recovery protocol"})["structuredContent"]
        self.assertEqual(hits["retrieval"]["relevance"]["state"], "insufficient")
        self.assertEqual(server.call_tool("brain_search", {
            "query": "Recovery protocol", "target": "v1.0.0-alpha.1"
        })["structuredContent"]["retrieval"]["scope"]["state"], "matched")
        (self.root / "README.md").write_text("uncommitted", encoding="utf8")
        self.assertEqual(revision_scope(self.reader, "demo", "branch:main", check_dirty=True)["state"],
                         "target_dirty")
        self.assertEqual(self.reader.total_changes, 0)

    def test_preview_is_not_a_full_check_and_never_clears_an_action(self):
        (self.root / "README.md").write_text("Review assets", encoding="utf8")
        self.index()
        with patch.object(continuity, "operational_readiness", side_effect=AssertionError), \
             patch.object(continuity, "reconcile_work_items", side_effect=AssertionError):
            report = recovery_review(self.reader, "demo")
        self.assertIsNone(report["safe_to_resume"])
        self.assertFalse(report["can_act"])
        self.assertEqual(report["verification"], "not_run")
        self.assertEqual(self.reader.total_changes, 0)
        self.assertNotIn(str(self.root), str(report))
        self.assertTrue(revision_scope(self.reader, "demo", "v1.0.0-alpha.1")["blocked"])

    def test_new_head_does_not_promote_results_from_an_older_index(self):
        self.old_checkout()
        self.git("switch", "published")
        task = "Recovery protocol"
        target = "v1.0.0-alpha.2"
        self.assertEqual(revision_scope(self.reader, "demo", target)["state"], "matched")
        check = {}
        pack = build_context_pack(self.reader, task, "demo", target=target, diagnostics=check)
        self.assertEqual(check["relevance"]["reason"], "index_evidence_changed")
        self.assertIn("## Retrieval Abstention", pack)
        self.assertNotIn("for accepted assets", pack)
        with closing(db.connect(self.db)) as writer:
            db.ingest_repo(writer, self.root, project="demo")
        current = build_context_pack(self.reader, task, "demo", target=target)
        self.assertIn("for accepted assets and inspections", current)
        with patch("rta_brain.ingest.read_text", return_value=None):
            self.assertIn("index_evidence_unverified", build_context_pack(self.reader, task, "demo", target=target))
        self.assertEqual(self.reader.total_changes, 0)

    def test_local_export_rechecks_checkout_even_when_the_database_has_not_changed(self):
        from rta_brain.passport import passport_preview, passport_snapshot, local_passport_preview
        self.old_checkout()
        revision = passport_snapshot(self.reader, "demo")["revision"]
        selection = {"checkpoint_fields": ["objective"]}
        args = (self.reader, "demo", revision, selection)
        self.assertNotIn("review_stamp", passport_preview(*args))
        first = local_passport_preview(*args)
        self.assertNotIn("revision_context", first["document"])
        self.assertNotIn(self.git("rev-parse", "--short=12", "HEAD"), first["markdown"])
        with self.assertRaisesRegex(ValueError, "target"):
            local_passport_preview(*args, target="v1.0.0-alpha.2", include_revision=True)
        chosen = local_passport_preview(*args, target="v1.0.0-alpha.1", include_revision=True)
        self.assertEqual(chosen["document"]["revision_context"]["state"], "matched")
        self.assertIn(self.git("rev-parse", "--short=12", "HEAD"), chosen["markdown"])
        self.assertNotIn(str(self.root), chosen["json"])
        self.git("switch", "published")
        self.assertEqual(passport_snapshot(self.reader, "demo")["revision"], revision)
        with self.assertRaisesRegex(ValueError, "Checkout changed"):
            local_passport_preview(*args, expected_stamp=first["review_stamp"])
        self.assertEqual(self.reader.total_changes, 0)

    def test_passport_decision_requires_review_even_in_the_same_second(self):
        (self.root / "README.md").write_text("Review assets", encoding="utf8")
        self.index()
        with closing(db.connect(self.db)) as writer:
            db.remember(writer, "Do not export until signed off", project="demo", memory_type="decision",
                        provenance={"metadata": {"source": "passport-operator"}})
            draft = recovery_review(self.reader, "demo", local=True)
            self.assertIn("checkpoint_required", draft["reasons"])
            self.assertEqual(draft["checkpoint_version"], 1)
            self.assertNotIn("Do not export", json.dumps(draft))
            db.save_checkpoint(writer, "demo", "Review assets", expected_version=1)
            self.assertNotIn("checkpoint_required", recovery_review(self.reader, "demo")["reasons"])

    def test_review_reopens_after_another_edit_and_keeps_paths_private(self):
        folder = self.root / "assets" / "batch" / "accepted"
        folder.mkdir(parents=True)
        (folder / "a.mp4").write_bytes(b"demo")
        ledger = self.root / "content" / "batch" / "accepted-assets.md"
        ledger.parent.mkdir(parents=True)
        header = "| Source | Path | Tech QA | Frame QA | Decision |\n| --- | --- | --- | --- | --- |\n"
        def row(name):
            return f"| {name} | {chr(96)}assets/batch/accepted/{name}.mp4{chr(96)} | pass | pass | accepted |\n"
        ledger.write_text(header + row("a"), encoding="utf8")
        self.index()
        (folder / "extra.mp4").write_bytes(b"not approved")
        report = recovery_review(self.reader, "demo", reconcile=True)
        self.assertIn("work_state_conflicts", report["reasons"])
        self.assertIn("file_without_ledger_entry", report["problems"])
        self.assertNotIn("extra.mp4", json.dumps(report))
        local = recovery_review(self.reader, "demo", reconcile=True, local=True)
        self.assertIn("extra.mp4", json.dumps(local["items"]))
        self.assertNotIn(str(self.root), str(local))
        ledger.write_text(header + row("a") + row("extra"), encoding="utf8")
        self.assertIn("ledger_index_stale", recovery_review(
            self.reader, "demo", reconcile=True)["problems"])
        with closing(db.connect(self.db)) as writer:
            db.ingest_repo(writer, self.root, project="demo")
        self.assertNotIn("work_state_conflicts", recovery_review(
            self.reader, "demo", reconcile=True)["reasons"])
        (folder / "extra.mp4").write_bytes(b"changed again")
        (folder / "another.mp4").write_bytes(b"unreviewed")
        self.assertFalse(recovery_review(self.reader, "demo", reconcile=True)["safe_to_resume"])
        self.assertEqual(self.reader.total_changes, 0)

    def test_timeout_cannot_clear_or_poison_next_read(self):
        (self.root / "README.md").write_text("Review assets", encoding="utf8")
        self.index()
        with patch("rta_brain.recovery.time.monotonic", side_effect=[0] + [42] * 500):
            result = bounded_resume(self.reader, "demo", "Review assets", seconds=2)
        self.assertFalse(result["safe_to_resume"])
        self.assertIn("verification_timeout", result["reasons"])
        self.assertEqual(self.reader.execute("PRAGMA quick_check").fetchone()[0], "ok")

    def test_same_ledger_path_changed_after_qa(self):
        import hashlib
        folder = self.root / "accepted"
        folder.mkdir()
        asset = folder / "a.txt"
        asset.write_text("demo", encoding="utf8")
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        (self.root / "accepted-assets.md").write_text(
            "| Path | QA | Decision | SHA256 |\n| --- | --- | --- | --- |\n"
            f"| accepted/a.txt | pass | accepted | {digest} |\n", encoding="utf8")
        self.index()
        self.assertFalse(recovery_review(self.reader, "demo", reconcile=True)["problems"])
        asset.write_text("edit", encoding="utf8")
        self.assertIn("ledger_content_unverified",
                      recovery_review(self.reader, "demo", reconcile=True)["problems"])

    def test_cancel_interrupts_sqlite_and_does_not_poison_the_reader(self):
        (self.root / "README.md").write_text("Check recovery", encoding="utf8")
        self.index()
        def query(conn, *args, **kwargs):
            conn.execute("WITH RECURSIVE r(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM r WHERE n<20000) "
                         "SELECT sum(n) FROM r").fetchone()
            self.fail("SQLite should have interrupted this query")
        from unittest.mock import Mock
        cancelled = Mock(side_effect=[False, True, True, True, True])
        with patch.object(continuity, "resume_task", side_effect=query):
            result = bounded_resume(self.reader, "demo", "Check recovery", cancelled=cancelled)
        self.assertFalse(result["safe_to_resume"])
        self.assertEqual(result["reasons"], ["verification_cancelled"])
        self.assertEqual(self.reader.execute("PRAGMA quick_check").fetchone()[0], "ok")
