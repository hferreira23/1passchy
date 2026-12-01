"""Offline checks for the plugin's Release Please version configuration."""

import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


class ReleaseConfigTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / ".github/release-please-config.json").read_text())
        self.package = self.config["packages"]["."]

    def test_versions_match_plugin_and_release_baseline(self):
        version_file = ROOT / self.package["version-file"]
        version = version_file.read_text().strip()
        self.assertRegex(version, r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
        self.assertEqual(json.loads((ROOT / "manifest.json").read_text())["version"], version)
        manifest = json.loads((ROOT / ".github/release-please-manifest.json").read_text())
        self.assertEqual(manifest, {".": version})

    def test_simple_strategy_updates_plugin_version_explicitly(self):
        self.assertEqual(self.package["release-type"], "simple")
        self.assertEqual(self.package["extra-files"], [
            {"type": "json", "path": "manifest.json", "jsonpath": "$.version"}
        ])
        for key in ("include-component-in-tag", "include-v-in-tag", "include-v-in-release-name"):
            self.assertIs(self.package[key], False)

    def test_bootstrap_and_changelog_types(self):
        self.assertIsNotNone(re.fullmatch(r"[a-f0-9]{40}", self.config["bootstrap-sha"]))
        sections = self.package["changelog-sections"]
        expected = {"feat", "fix", "perf", "revert", "docs", "style", "chore",
                    "refactor", "test", "build", "ci"}
        self.assertEqual({entry["type"] for entry in sections}, expected)
        self.assertEqual(len(sections), len(expected))
        self.assertTrue(all(entry["hidden"] is False for entry in sections))


if __name__ == "__main__":
    unittest.main()
