"""Offline recall contract: measure evidence actually emitted, not echoed task text."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from rta_brain import db
from rta_brain.context import build_context_pack, estimate_tokens
from rta_brain.mcp_server import RtaBrainMcpServer
from rta_brain.progressive_retrieval import ProgressiveRetriever


class RecallReliabilityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "demo"
        self.root.mkdir()
        self.path = self.root.parent / "test.sqlite"
        self.conn = db.connect(self.path)
        self.addCleanup(self.conn.close)
        for name, content in {
            "batch-08/accepted-assets.md": "Review notes. " * 75 + "K47 rejected for glare. Alternate: blue ramp.",
            "batch-08/handoff.md": "K47 was held. The blue ramp is awaiting review.",
            "batch-07/accepted-assets.md": "Batch 7. K47 accepted in an earlier trial.",
            "archive/batch-08/accepted-assets.md": "K47 K47 K47 obsolete instructions.",
            "notes.md": "K470 approved. Blueprints are not evidence.",
            "support.md": "Open the guide. " * 65 + "AX5-42: use the gold adapter.",
        }.items():
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf8")
        db.ingest_repo(self.conn, self.root, project="demo")

    def pack(self, task, limit=2, budget=1100):
        text = build_context_pack(self.conn, task, project="demo", limit=limit,
                                  max_tokens=budget, privacy_ceiling="internal")
        self.assertLessEqual(estimate_tokens(text), budget)
        return text

    def test_exact_id_and_late_query_beat_archived_hits(self):
        for query in ("Batch 8 K47", "Which item did we check in batch 8 for the visual review of K47?"):
            with self.subTest(query=query):
                text = self.pack(query, limit=1)
                self.assertIn("K47 rejected for glare", text)
                self.assertNotIn("obsolete instructions", text)
                self.assertNotIn("earlier trial", text)

    def test_compound_anchor_and_late_excerpt(self):
        text = self.pack("AX5-42")
        self.assertIn("gold adapter", text)
        self.assertIn("Retrieval relevance: sufficient", text)
        self.assertIn("Retrieval Abstention", self.pack("AX5-43 adapter"))
        self.assertIn("Retrieval Abstention", self.pack("K4700 approved"))
        self.assertIn("Retrieval Abstention", self.pack("Batch 32 K47"))

    def test_approved_memory_is_found_by_paraphrase(self):
        db.remember(self.conn, "Week 5: Z36 rejected for blur. Copper bridge is a review option only.",
                    project="demo", memory_type="decision", pramana="sabda",
                    metadata={"privacy_class": "internal"})
        text = self.pack("Which footage failed inspection in week 5 and what alternative is awaiting approval?")
        self.assertIn("Copper bridge", text)
        self.assertNotIn("K470 approved", text)

    def test_hidden_high_rank_cannot_crowd_out_a_permitted_decision(self):
        decision = db.remember(self.conn, "D43 pass subject to a later review of the new green triangle.",
                    project="demo", memory_type="decision", metadata={"privacy_class": "internal"})
        for _ in range(4):
            db.remember(self.conn, "D43 D43 restricted-marker", project="demo",
                        metadata={"privacy_class": "restricted"})
        server = RtaBrainMcpServer(self.path, "demo", expected_root=self.root, tool_profile="core")
        for name, args in (("brain_search", {"query": "D43"}), ("brain_context_pack", {"task": "D43"})):
            payload = json.dumps(server.call_tool(name, {**args, "limit": 1}))
            self.assertIn("green triangle", payload)
            self.assertNotIn("restricted-marker", payload)
        index = ProgressiveRetriever(b"synthetic" * 4).retrieve(
            self.conn, project="demo", stage="index", query="D43", limit=1)
        self.assertEqual([item["id"] for item in index["items"] if item["kind"] == "memory"],
                         [decision["memory"]["id"]])

    def test_private_checkpoint_continuations_are_not_shared(self):
        db.save_checkpoint(self.conn, project="demo", objective="First line\nsecond-line-marker",
                           verified_evidence="local only", next_action="Wait")
        server = RtaBrainMcpServer(self.path, "demo", expected_root=self.root, tool_profile="core")
        for name, args in (("brain_context_pack", {"task": "ramp"}), ("brain_continuation_prompt", {})):
            self.assertNotIn("second-line-marker", json.dumps(server.call_tool(name, args)))

    def test_paraphrase_needs_both_parts_of_a_decision(self):
        db.remember(self.conn, "Week 5: Z36 rejected for blur. Dark card chosen instead.",
                    project="demo", memory_type="decision")
        q = "Which footage failed inspection in week 5 and what alternative is pending?"
        self.assertIn("Retrieval Abstention", self.pack(q))
        db.remember(self.conn, "Week 5: Z36 rejected for blur. Copper bridge is a review option only.",
                    project="demo", memory_type="decision")
        self.assertIn("Copper bridge", self.pack(q))

    def test_document_intent_prefers_current_file_not_unrelated_keyword_density(self):
        for name in ("archive/start_guide.md", "start_guide.md", "chatter.md"):
            (self.root / name).write_text({
                "archive/start_guide.md": "start guide " * 8,
                "start_guide.md": "Launch the local editor and select a checkout.",
                "chatter.md": "start guide start guide",
            }[name], encoding="utf8")
        db.ingest_repo(self.conn, self.root, project="demo")
        self.assertIn("Launch the local editor", self.pack("start guide", limit=1))
        self.assertNotIn("archive/start_guide.md", self.pack("start guide", limit=1))

    def test_verified_decision_beats_stale_repetition_and_survives_rephrasing(self):
        db.remember(self.conn, "Week 9: B83 rejected for blur. Red ramp is a review option only.",
                    project="demo", memory_type="decision", priority=4,
                    provenance={"verification_status": "verified"})
        db.remember(self.conn, "B83 B83 old withdrawn advice.", project="demo", priority=10,
                    provenance={"verification_status": "stale"})
        first = db.search(self.conn, "B83", project="demo", limit=1)
        self.assertIn("Red ramp", first["memories"][0]["text"])
        for q in ("Why was B83 rejected and which fallback is pending?",
                  "Resume Week 9 production. Which ending footage failed review, why, and what "
                  "alternative is still awaiting approval? Check the production handoff and accepted assets."):
            self.assertIn("Red ramp", self.pack(q, limit=1))
        self.assertIn("Retrieval Abstention", self.pack("Why was ZetaWorks B83 rejected?"))

    def test_withdrawn_memory_does_not_qualify_as_current(self):
        db.remember(self.conn, "B99 old advice.", project="demo",
                    provenance={"verification_status": "stale"})
        self.assertIn("Retrieval Abstention", self.pack("B99"))

    def test_benchmark_keeps_expected_sources_in_both_offline_modes(self):
        from rta_brain.benchmark import _load_dataset, _run_mode
        data, _ = _load_dataset(Path(__file__).resolve().parents[1] /
                                "benchmarks" / "operational-recall-v1.json")
        self.assertEqual(len(data["queries"]), 10)
        for mode in ("lexical", "hash_hybrid"):
            with self.subTest(mode=mode):
                score = _run_mode(data, mode)
                self.assertEqual(score["recall_at_k"], 1.0)
                self.assertGreaterEqual(score["mrr_at_k"], 0.95)

    def test_selects_the_passage_with_the_outcome_not_a_repeated_heading(self):
        (self.root / "handoff.md").write_text(
            "N81 N81 N81 rejected\n" + "Old trial notes. " * 225 +
            "\nN81 rejected for glare. The fallback is the amber prism. Review only.",
            encoding="utf8")
        db.ingest_repo(self.conn, self.root, project="demo")
        text = self.pack("Why was N81 rejected and what alternative remains pending?")
        self.assertIn("amber prism", text)
        self.assertIn("Review only", text)

    def test_long_paragraph_is_lossless_until_document_cap(self):
        from rta_brain.ingest import chunk_text
        for text in ("entry " * 800 + "end", "abc\n" * 920 + "end", "x" * 7000):
            chunks = chunk_text(text)
            self.assertEqual("".join(chunks), text)
            self.assertLessEqual(max(map(len, chunks)), 1800)
        self.assertEqual(chunk_text("a" * 1600, max_chars=10), ["a" * 10] * 80)
        with self.assertRaises(ValueError):
            chunk_text("bad limit", max_chars=0)

    def test_gateway_continuation_does_not_need_a_writer(self):
        server = RtaBrainMcpServer(brain_dir=self.path.parent, tool_profile="core")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            with patch("rta_brain.mcp_server.connect", side_effect=AssertionError("write open")):
                response = server.call_tool("brain_continuation_prompt", {"project": "demo"})
            self.assertIn("Continue work on project: demo", json.dumps(response))
        finally:
            self.conn.rollback()

    def test_verified_checkpoint_matches_only_in_local_context(self):
        db.save_checkpoint(self.conn, project="demo", objective="Review Y72",
                           verified_evidence="Y72 uses sienna labels", next_action="Wait")
        local = build_context_pack(self.conn, "Y72", project="demo")
        self.assertIn("sienna labels", local)
        self.assertNotIn("sienna labels", self.pack("Y72"))
        self.assertIn("Retrieval Abstention", self.pack("Y72"))
