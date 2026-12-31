import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ctf_compose_hardener import generate_hardening_overlay, scan_compose_file, to_sarif


class ComposeHardenerTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[1] / "examples"

    def test_insecure_compose_flags_critical_rules(self):
        findings = scan_compose_file(self.root / "insecure-compose.yml")
        ids = {f.rule_id for f in findings}
        for expected in ("CH001", "CH002", "CH003", "CH004", "CH005", "CH006", "CH007", "CH011", "CH012"):
            self.assertIn(expected, ids)

    def test_hardened_compose_has_zero_findings(self):
        findings = scan_compose_file(self.root / "hardened-compose.yml")
        self.assertEqual(findings, [])

    def test_sarif_and_overlay(self):
        findings = scan_compose_file(self.root / "insecure-compose.yml")
        sarif = to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))
        overlay = generate_hardening_overlay(self.root / "insecure-compose.yml")
        self.assertIn("read_only: true", overlay)
        self.assertIn("internal: true", overlay)


if __name__ == "__main__":
    unittest.main()
