import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from rta_brain import console, db


class PassportApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "atlas"
        self.repo.mkdir()
        self.brains = self.root / "brains"
        self.path = self.brains / "atlas.sqlite"
        with closing(db.connect(self.path)) as conn:
            db.init_project(conn, "atlas", str(self.repo))
            db.save_checkpoint(conn, "atlas", "Resume operator acceptance")
        self.server, self.config, url = console.create_dashboard_server(
            Path(__file__).resolve().parents[1], self.brains, default_db=self.path,
            default_project="atlas", port=0,
        )
        self.url = url.split("/#", 1)[0].rstrip("/")
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temp.cleanup()

    def post(self, data=None, *, token=True, status=200, endpoint="/api/passport"):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-Rta-Smriti-Token"] = self.config.capability_token
        request = urllib.request.Request(self.url + endpoint, headers=headers,
            data=json.dumps({"db_path": str(self.path), "project": "atlas", **(data or {})}).encode())
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                self.assertEqual(response.status, status)
                return json.load(response)
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, status, exc.read().decode())

    def test_read_only_recovery_under_writer_and_post_change_recheck(self):
        endpoint = "/api/recovery"
        self.post(endpoint=endpoint, token=False, status=403)
        self.post({"mode": "apply"}, endpoint=endpoint, status=400)
        task = {"mode": "verify", "task": "queue recovery", "expected_version": 2}
        self.post(task, endpoint=endpoint, status=400)
        doc = self.repo / "README.md"
        doc.write_text("Queue recovery policy and accepted records.", encoding="utf8")
        with closing(db.connect(self.path)) as writer, patch.object(console, "_open_db", side_effect=AssertionError):
            db.ingest_repo(writer, self.repo, project="atlas")
            db.save_checkpoint(writer, "atlas", "Queue recovery", expected_version=1)
            writer.execute("BEGIN IMMEDIATE")
            self.assertIsNone(self.post(endpoint=endpoint)["safe_to_resume"])
            review = self.post({"mode": "review"}, endpoint=endpoint)
            self.assertNotIn(str(self.repo), str(review))
            self.assertEqual(len(review["workers"]), 3)
            result = self.post(task, endpoint=endpoint)
            self.assertTrue(result["safe_to_resume"], result)
            self.assertFalse(result["can_act"])
            self.assertNotIn("context_pack", result)
            doc.write_text("A change that is not indexed.", encoding="utf8")
            self.assertFalse(self.post(task, endpoint=endpoint)["safe_to_resume"])
            writer.rollback()

    def test_inspect_and_preview_are_query_only_under_writer(self):
        with closing(db.connect(self.path)) as writer, patch.object(console, "_open_db", side_effect=AssertionError("write connector")):
            writer.execute("BEGIN IMMEDIATE")
            result = self.post()
            preview = self.post({"action": "preview", "revision": result["revision"],
                                 "selection": {"checkpoint_fields": ["objective"]}})
            self.assertIn("Resume operator acceptance", preview["markdown"])
            self.assertNotIn("revision_context", preview["document"])
            self.assertEqual(len(preview["review_stamp"]), 64)
            self.post({"action": "preview", "revision": result["revision"], "review_stamp": "old",
                       "selection": {"checkpoint_fields": ["objective"]}}, status=400)
            writer.rollback()

    def test_cancel_only_the_matching_task_and_release_its_reader(self):
        from concurrent.futures import ThreadPoolExecutor
        endpoint = "/api/recovery"
        started = threading.Event()
        finish = threading.Event()
        def delayed_pass(*args, **kwargs):
            started.set()
            finish.wait(4)
            return {"status": "ok", "safe_to_resume": True, "reasons": []}
        data = {"mode": "verify", "task": "review", "expected_version": 1, "request_id": "a" * 32}
        with patch("rta_brain.continuity.resume_task", side_effect=delayed_pass), ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.post, data, endpoint=endpoint)
            try:
                self.assertTrue(started.wait(3))
                cancel = {"mode": "cancel", "request_id": data["request_id"]}
                self.post(cancel, token=False, status=403, endpoint=endpoint)
                self.assertFalse(self.post({**cancel, "project": "foreign"}, endpoint=endpoint)["requested"])
                self.assertFalse(self.post({**cancel, "request_id": "b" * 32}, endpoint=endpoint)["requested"])
                self.assertTrue(self.post(cancel, endpoint=endpoint)["requested"])
            finally:
                finish.set()
            result = pending.result(timeout=5)
        self.assertFalse(result["safe_to_resume"])
        self.assertIn("verification_cancelled", result["reasons"])
        self.assertFalse(self.post(cancel, endpoint=endpoint)["requested"])
        self.assertFalse(self.post(endpoint=endpoint)["can_act"])

    def test_auth_unknown_action_and_wrong_project(self):
        self.post(token=False, status=403)
        self.post({"action": "publish"}, status=400)
        self.post({"project": "foreign"}, status=400)

    def test_old_preview_is_rejected(self):
        before = self.post()
        with closing(db.connect(self.path)) as conn:
            db.save_checkpoint(conn, "atlas", "Another operator changed the task")
        self.post({"action": "preview", "revision": before["revision"],
                   "selection": {"checkpoint_fields": ["objective"]}}, status=400)
