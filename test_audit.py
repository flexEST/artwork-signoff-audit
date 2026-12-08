import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from audit import audit, no_duplicates


HERE = Path(__file__).resolve().parent
DEMO = HERE / "demo"


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((DEMO / "manifest.json").read_text())

    def run_audit(self):
        return audit(self.data, DEMO)["jobs"]

    def test_cli_reports_readiness_and_blockers(self):
        cp = subprocess.run([sys.executable, HERE / "audit.py", DEMO / "manifest.json"],
                            capture_output=True, text=True)
        self.assertEqual(cp.returncode, 1)
        out = json.loads(cp.stdout)
        self.assertEqual((out["ready"], out["blocked"]), (1, 2))
        self.assertEqual(out["jobs"][1]["findings"], ["superseded_by_r2"])
        self.assertEqual(out["jobs"][2]["findings"], ["artifact_digest_mismatch"])

    def test_no_approval_carry_forward(self):
        self.data["decisions"] = self.data["decisions"][:2]
        self.assertEqual(self.run_audit()[0]["findings"],
                         ["missing_approval:regulatory", "missing_approval:prepress"])

    def test_no_cross_market_approval(self):
        revision = dict(self.data["revisions"][-1], market="FR")
        self.data["revisions"].append(revision)
        self.data["print_plan"][0]["market"] = "FR"
        self.assertEqual(self.run_audit()[0]["findings"],
                         ["missing_approval:regulatory", "missing_approval:prepress"])

    def test_digest_binding(self):
        self.data["decisions"][-1]["sha256"] = self.data["revisions"][0]["sha256"]
        self.assertEqual(self.run_audit()[0]["findings"], ["missing_approval:prepress"])

    def test_revocation_then_reapproval(self):
        original = copy.deepcopy(self.data["decisions"][-1])
        self.data["decisions"].append(dict(original, status="revoked", actor="mock-qa"))
        first = self.run_audit()[0]
        self.assertEqual(first["findings"], ["revoked_approval:prepress"])
        self.assertEqual(first["decisions"]["prepress"]["actor"], "mock-qa")
        self.data["decisions"].append(original)
        self.assertEqual(self.run_audit()[0]["status"], "ready")

    def test_missing_and_escaping_paths(self):
        self.data["print_plan"][0]["artifact"] = "absent.pdf"
        self.assertEqual(self.run_audit()[0]["findings"], ["artifact_unavailable"])
        self.data["print_plan"][0]["artifact"] = "../absent.pdf"
        with self.assertRaisesRegex(ValueError, "must be relative"):
            self.run_audit()

    def test_duplicate_data_invalid(self):
        self.data["revisions"].append(self.data["revisions"][0])
        with self.assertRaisesRegex(ValueError, "duplicate revision"):
            self.run_audit()
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            json.loads('{"x": 1, "x": 2}', object_pairs_hook=no_duplicates)

    def test_ready_exit(self):
        self.data["print_plan"] = self.data["print_plan"][:1]
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            filename = self.data["print_plan"][0]["artifact"]
            (root / filename).write_bytes((DEMO / filename).read_bytes())
            (root / "run.json").write_text(json.dumps(self.data))
            cp = subprocess.run([sys.executable, HERE / "audit.py", root / "run.json"],
                                capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(json.loads(cp.stdout)["ready"], 1)


if __name__ == "__main__":
    unittest.main()
