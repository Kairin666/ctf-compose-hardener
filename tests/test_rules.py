import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ctf_compose_hardener import (
    compute_posture,
    generate_hardening_overlay,
    scan_compose_file,
    to_github_annotations,
    to_sarif,
)


class ComposeHardenerTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[1] / "examples"

    def test_insecure_compose_flags_critical_rules(self):
        findings = scan_compose_file(self.root / "insecure-compose.yml")
        ids = {f.rule_id for f in findings}
        for expected in ("CH001", "CH002", "CH003", "CH004", "CH005", "CH006", "CH007", "CH011", "CH012", "CH014", "CH020"):
            self.assertIn(expected, ids)
        posture = compute_posture(findings)
        self.assertEqual(posture["grade"], "F")

    def test_hardened_compose_gets_grade_a(self):
        findings = scan_compose_file(self.root / "hardened-compose.yml")
        self.assertEqual(findings, [])
        self.assertEqual(compute_posture(findings)["score"], 100)
        self.assertEqual(compute_posture(findings)["grade"], "A")

    def test_new_v02_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "compose.yml"
            p.write_text(
                "services:\n"
                "  app:\n"
                "    image: alpine:3.20\n"
                "    userns_mode: host\n"
                "    cap_add:\n"
                "      - SYS_ADMIN\n"
                "    security_opt:\n"
                "      - seccomp=unconfined\n"
                "    tmpfs:\n"
                "      - /tmp:rw,size=32m\n"
                "    devices:\n"
                "      - /dev/fuse:/dev/fuse\n"
                "    volumes:\n"
                "      - ./data:/app/data\n",
                encoding="utf-8",
            )
            ids = {f.rule_id for f in scan_compose_file(p)}
            for expected in ("CH013", "CH015", "CH016", "CH017", "CH018", "CH019"):
                self.assertIn(expected, ids)

    def test_ignores_sarif_github_and_overlay(self):
        findings = scan_compose_file(self.root / "insecure-compose.yml", ignores={("CH001", "web")})
        self.assertNotIn("CH001", {f.rule_id for f in findings})
        sarif = to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        ann = to_github_annotations(findings)
        self.assertIn("::error file=", ann)
        overlay = generate_hardening_overlay(self.root / "insecure-compose.yml")
        self.assertIn("cpus: 1.0", overlay)


if __name__ == "__main__":
    unittest.main()
