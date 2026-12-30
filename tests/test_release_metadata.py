import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

from rta_brain import __version__

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_PYTHON_VERSION = "1.1.0a14"
EXPECTED_DISPLAY_VERSION = "1.1.0-alpha.14"
RELEASE_CANDIDATE = "v1.1.0-alpha.14"
PUBLISHED_CURRENT = RELEASE_CANDIDATE
PUBLISHED_BASELINE = "v1.1.0-alpha.13"
PUBLISHED_BASELINE_COMMIT = "f91995ba357aedaf735e633ebf4ea3ed5ef8503d"


class ReleaseMetadataTests(unittest.TestCase):
    def test_public_demo_is_bound_to_current_engine_and_receipt(self):
        demo = ROOT / "launch-site/public/evidence-demo"
        proof = json.loads((demo / "proof.json").read_text(encoding="utf-8"))
        page = (demo / "index.html").read_text(encoding="utf-8")
        self.assertEqual(proof["runtime"], __version__)
        self.assertIn(RELEASE_CANDIDATE, page)
        self.assertIn(proof["receipt"]["receipt_digest"], page)
        self.assertRegex(proof["source_baseline_commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(set(proof["module_sha256"]), {
            "db.py", "temporal.py", "context_host.py", "context_receipts.py",
            "context_selection.py", "context_candidates.py",
        })
        for name, expected in proof["module_sha256"].items():
            content = (ROOT / "rta_brain" / name).read_text(encoding="utf-8")
            self.assertEqual(hashlib.sha256(content.encode("utf-8")).hexdigest(), expected, name)

    def test_unified_setup_release_keeps_native_claude_handoff_unverified(self):
        for relative in (
            "README.md", "docs/AGENT_SETUP.md",
            f"docs/RELEASE_NOTES_{RELEASE_CANDIDATE}.md",
            "launch-assets/press/PRODUCT_FACT_SHEET.md", "launch-site/src/main.jsx",
        ):
            with self.subTest(surface=relative):
                source = " ".join((ROOT / relative).read_text(encoding="utf-8").split())
                self.assertIn("Claude", source)
                self.assertTrue("handoff remain unverified" in source, f"Missing native handoff limit: {relative}")
        guide = (ROOT / "docs/AGENT_SETUP.md").read_text(encoding="utf-8")
        self.assertIn(RELEASE_CANDIDATE, guide)
        self.assertNotIn("Local candidate, not yet published", guide)
        self.assertIn("three", guide)
        self.assertIn("model provider", guide)

    def test_current_release_surfaces_pass_readiness(self):
        from rta_brain.console import _release_surface_checks

        for check in _release_surface_checks(ROOT):
            with self.subTest(surface=check["name"]):
                self.assertTrue(check["ok"], check["note"])

    def test_source_install_guides_upgrade_only_virtual_environment_pip(self):
        for relative, expected_count in (
            ("README.md", 2),
            ("docs/INSTALLATION.md", 3),
            ("launch-site/src/main.jsx", 3),
        ):
            with self.subTest(surface=relative):
                source = (ROOT / relative).read_text(encoding="utf-8")
                if relative.endswith(".jsx"):
                    source = source.replace("\\\\", "\\")
                flows = re.findall(
                    r"(?:python3? -m venv \.venv)[^\n]*\n([^\n]*)\n([^\n]*)",
                    source,
                )
                self.assertEqual(len(flows), expected_count)
                for upgrade, install in flows:
                    self.assertIn("-m pip install --upgrade pip", upgrade)
                    self.assertIn("-m pip install .", install)
                    executable = (
                        r".\.venv\Scripts\python.exe"
                        if "Scripts" in install else "./.venv/bin/python"
                    )
                    self.assertIn(executable, upgrade)
                    self.assertIn(executable, install)

    def test_v1_release_surfaces_are_consistent(self):
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        package = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        package_lock = json.loads((ROOT / "package-lock.json").read_text(encoding="utf-8"))
        binary_smoke = (ROOT / "scripts" / "smoke_binary.py").read_text(encoding="utf-8")
        dashboard = (ROOT / "dashboard-src" / "src" / "main.jsx").read_text(encoding="utf-8")
        citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        fact_sheet = (ROOT / "launch-assets" / "press" / "PRODUCT_FACT_SHEET.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        contributors = (ROOT / "CONTRIBUTORS.md").read_text(encoding="utf-8")
        launch_site = (ROOT / "launch-site" / "src" / "main.jsx").read_text(encoding="utf-8")
        usage = (ROOT / "docs" / "USAGE_GUIDE.md").read_text(encoding="utf-8")
        architecture = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
        federation_guide = (ROOT / "docs" / "FEDERATION_GUIDE.md").read_text(encoding="utf-8")
        release_notes = (ROOT / "docs" / f"RELEASE_NOTES_{RELEASE_CANDIDATE}.md").read_text(encoding="utf-8")
        release_verification = (ROOT / "docs" / "RELEASE_VERIFICATION.md").read_text(encoding="utf-8")
        threat_model = (ROOT / "docs" / "security" / "v1.0-cognition-threat-model.md").read_text(encoding="utf-8")
        installed_smoke = (ROOT / "scripts" / "build_installed_smoke.py").read_text(encoding="utf-8")
        launch_qa = (ROOT / "scripts" / "launch_site_qa.mjs").read_text(encoding="utf-8")

        self.assertEqual(__version__, EXPECTED_PYTHON_VERSION)
        self.assertEqual(pyproject["project"]["version"], EXPECTED_PYTHON_VERSION)
        self.assertEqual(package["version"], EXPECTED_DISPLAY_VERSION)
        self.assertEqual(package_lock["version"], EXPECTED_DISPLAY_VERSION)
        self.assertEqual(package_lock["packages"][""]["version"], EXPECTED_DISPLAY_VERSION)
        self.assertIn("expected_version = str(tomllib.loads", binary_smoke)
        self.assertIn("expected_version not in version", binary_smoke)
        self.assertIn('run(executable, "--json", "doctor", cwd=root)', binary_smoke)
        self.assertNotIn('"0.9.1a1" not in version', binary_smoke)
        self.assertLess(binary_smoke.index("root = Path(__file__)"), binary_smoke.index("expected_version = str(tomllib.loads"))
        self.assertIn(f"{RELEASE_CANDIDATE} Operator Console", dashboard)
        self.assertIn(f"version: {RELEASE_CANDIDATE.removeprefix('v')}", citation)
        self.assertFalse((ROOT / "ROADMAP.md").exists())
        self.assertNotIn("ROADMAP.md", readme)
        self.assertIn("## [1.1.0-alpha] - 2026-09-05", changelog)
        self.assertIn(f"**Current public prerelease:** [`{RELEASE_CANDIDATE}`]", fact_sheet)
        self.assertIn("**Release bundle:** SHA-256 checksums", fact_sheet)
        self.assertIn("## Verified Operational Continuity", readme)
        self.assertIn(f"Current release: {RELEASE_CANDIDATE}", readme)
        self.assertIn("docs/PROJECT_PASSPORT.md", readme)
        self.assertIn("Project Passport", launch_site)
        self.assertIn("Verified Source Lens", launch_site)
        self.assertIn("Cross-Agent Continuity", launch_site)
        self.assertIn("Explainable Change Impact", launch_site)
        self.assertIn("docs/change-impact.md", readme)
        self.assertIn("impact_protocol", binary_smoke)
        impact_guide = (ROOT / "docs" / "change-impact.md").read_text(encoding="utf-8")
        self.assertIn(RELEASE_CANDIDATE, impact_guide)
        self.assertIn("does not verify working-tree freshness", " ".join(impact_guide.split()))
        self.assertNotIn("artifacts do not include this explorer", impact_guide)
        self.assertIn("docs/CROSS_AGENT_CONTINUITY.md", readme)
        self.assertIn("continuity_bridge_protocol", binary_smoke)
        self.assertIn("agent_setup_protocol", binary_smoke)
        self.assertIn('"native_model_use_verified": False', binary_smoke)
        self.assertIn("docs/SOURCE_LENS.md", readme)
        self.assertIn("source-lens", binary_smoke)
        site_html = (ROOT / "launch-site" / "index.html").read_text(encoding="utf-8")
        self.assertIn(RELEASE_CANDIDATE, site_html)
        self.assertIn("Verified Operational Continuity", site_html)
        coverage_url = "https://www.harness.institute/research/rta-smriti-brain-keeps-agent-memory-local"
        self.assertNotIn(coverage_url, readme + launch_site)
        self.assertNotIn("codexworkshop.com/research/rta-smriti", readme + launch_site)
        self.assertIn("Project Reality", launch_site)
        self.assertIn("project-reality-v1.1.0.png", launch_site)
        self.assertNotIn("Creator-Brief", readme + fact_sheet + launch_site)
        self.assertIn(f"/releases/tag/{RELEASE_CANDIDATE}", launch_site)
        self.assertIn("Featured on The Next New Thing", launch_site)
        self.assertIn("captured from v1.0.2", launch_site)
        self.assertIn('"--strictPort"', launch_qa)
        self.assertIn('"PYTHONPATH"', installed_smoke)
        self.assertIn("PYTHONSAFEPATH", installed_smoke)
        self.assertIn("rta_brain.__file__", installed_smoke)
        self.assertIn('key.upper().startswith("PIP_")', installed_smoke)
        self.assertIn('environment["PIP_CONFIG_FILE"] = os.devnull', installed_smoke)
        self.assertIn("unexpectedServerExit", launch_qa)
        self.assertIn("Promise.race([runQa(), unexpectedServerExit])", launch_qa)
        self.assertIn("RTA_SMIRTI_QA_KILL_AFTER_CLAIM", launch_qa)
        self.assertIn("**Governed federation:**", readme)
        self.assertNotIn("v1.0.1-alpha remains the current public prerelease", readme + release_notes)
        self.assertIn("## Project Reality In v1", usage)
        self.assertIn("--json cognition --project", usage)
        self.assertIn("--json media list --project", usage)
        self.assertIn("## Project Cognition Layer", architecture)
        self.assertIn("## Local Multimodal Evidence", architecture)
        self.assertIn("## Stable Interfaces", architecture)
        self.assertIn("## Governed Federation", architecture)
        self.assertIn("## Trust Model", federation_guide)
        self.assertIn("cannot erase plaintext", federation_guide)
        self.assertTrue((ROOT / "launch-assets" / "screenshots" / "governed-federation-v1.1b.png").is_file())
        self.assertTrue((ROOT / "launch-site" / "public" / "assets" / "governed-federation-v1.1b.png").is_file())
        self.assertIn("governed-federation-v1.1b.png", launch_site)
        self.assertIn("Alpha prerelease", release_notes)
        self.assertIn("governed federation", release_notes.casefold())
        self.assertIn("trusted lifecycle supervisor", release_notes.casefold())
        self.assertIn("## Published v1.0.4-alpha Verification", release_verification)
        self.assertIn("33100314048", release_verification)
        self.assertIn("62dd2a5a2befd4365994e2668e5e655ddc262771a0ff27751f35d7e8aa526837", release_verification)
        self.assertIn("## Published v1.0.3-alpha Verification", release_verification)
        self.assertIn("## Published v1.0.2-alpha Verification", release_verification)
        self.assertIn("## Published v1.0.1-alpha Verification", release_verification)
        self.assertIn("c2dff01b368bdb4d2b759e7a077d07ae0985a966", release_verification)
        self.assertIn("## Published v1.0.0-alpha Verification", release_verification)
        self.assertIn("a1b05022aff6df3a066ae5abcad3877f6407eafb", release_verification)
        self.assertIn("/releases/tag/v1.0.0-alpha", release_verification)
        self.assertNotIn("Pending the approved `v1.0.0-alpha` tag workflow", release_verification)
        self.assertNotIn("Pending formal publication", release_verification)
        self.assertNotIn("Remaining publication gates", release_verification)
        self.assertIn("# v1 Project Cognition Threat Model", threat_model)

        self.assertIn("Conceived and researched by [Sulabh Dubey]", readme)
        self.assertIn("[OpenAI Codex](https://openai.com/codex/)", readme)
        self.assertIn("Rta-Smriti Brain was conceived, researched, and product-directed", contributors)
        self.assertIn("does not imply that OpenAI endorses", contributors)
        self.assertIn("Built with <a href=\"https://openai.com/codex/\">OpenAI Codex</a>", launch_site)
        self.assertIn("conceived, researched, and product-directed by Sulabh", release_notes)
        self.assertNotIn("given-names: OpenAI", citation)
        self.assertNotIn("zero Python runtime dependencies", fact_sheet)

    def test_optional_embeddings_require_a_patched_transformers_release(self):
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        optional = pyproject["project"]["optional-dependencies"]
        for extra in ("embeddings", "all-local"):
            self.assertIn("transformers>=5.10.0,<6", optional[extra])

    def test_v1_interfaces_are_documented_and_exposed(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        cli = (ROOT / "rta_brain" / "cli.py").read_text(encoding="utf-8")
        mcp = (ROOT / "rta_brain" / "mcp_server.py").read_text(encoding="utf-8")
        sdk = (ROOT / "rta_brain" / "sdk.py").read_text(encoding="utf-8")

        self.assertIn("v1 Project Reality CLI", readme)
        self.assertIn('"cognition"', cli)
        self.assertIn('"media"', cli)
        self.assertIn("brain_cognition_snapshot", mcp)
        self.assertIn("brain_multimodal_list", mcp)
        self.assertIn("class BrainClient", sdk)

    def test_tag_workflow_stages_the_documented_release_bundle(self):
        workflow = (ROOT / ".github" / "workflows" / "binaries.yml").read_text(encoding="utf-8")

        self.assertIn("scripts/package_release_artifacts.py", workflow)
        self.assertIn("--include-wheel", workflow)
        self.assertIn("release-artifacts/", workflow)
        self.assertIn("SHA256SUMS.txt", workflow)
        self.assertIn("--require-hashes -r ${{ matrix.lock }}", workflow)
        release_lock = (ROOT / "constraints" / "release-linux-py312.txt").read_text(encoding="utf-8")
        self.assertIn("pip-audit==2.10.1 --hash=sha256:", release_lock)
        self.assertIn("--format cyclonedx-json", workflow)
        self.assertIn("--sbom release-sbom.cdx.json", workflow)

    def test_installed_upgrade_smoke_uses_the_previous_public_release(self):
        smoke = (ROOT / "scripts" / "build_installed_smoke.py").read_text(encoding="utf-8")

        self.assertIn(f'BASELINE_REF = "{PUBLISHED_BASELINE}"', smoke)
        self.assertIn(f'BASELINE_COMMIT = "{PUBLISHED_BASELINE_COMMIT}"', smoke)
        self.assertIn("baseline_version == expected_version", smoke)
        self.assertIn("baseline and candidate package versions are identical", smoke)
        self.assertIn('"rollback-baseline"', smoke)
        self.assertIn('"reupgrade-candidate"', smoke)
        self.assertNotIn('"--force-reinstall", str(wheel)', smoke)

    def test_installed_smoke_ignores_ambient_pip_configuration(self):
        environment = dict(os.environ)
        environment.update({
            "PIP_INDEX_URL": "https://invalid.example/simple",
            "PIP_EXTRA_INDEX_URL": "https://invalid.example/extra",
            "PIP_TRUSTED_HOST": "invalid.example",
            "PIP_CONFIG_FILE": "C:\\invalid\\pip.ini",
        })
        probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import json, build_installed_smoke as m; "
                "print(json.dumps(m.isolated_subprocess_environment()))",
            ],
            cwd=ROOT / "scripts",
            env=environment,
            text=True,
            capture_output=True,
            check=True,
        )
        isolated = json.loads(probe.stdout)
        self.assertNotIn("PIP_INDEX_URL", isolated)
        self.assertNotIn("PIP_EXTRA_INDEX_URL", isolated)
        self.assertNotIn("PIP_TRUSTED_HOST", isolated)
        self.assertEqual(isolated["PIP_CONFIG_FILE"], os.devnull)
        self.assertEqual(isolated["PIP_NO_INPUT"], "1")


if __name__ == "__main__":
    unittest.main()
