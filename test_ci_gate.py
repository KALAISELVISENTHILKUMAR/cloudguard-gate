import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parent


def gate(raw, *flags):
    return subprocess.run([sys.executable, "ci_gate.py", "-", *flags], cwd=ROOT,
                          input=raw, capture_output=True, text=True, timeout=5)


class CiGateTests(unittest.TestCase):
    def test_stdin_clears_policy(self):
        result = gate((ROOT / "pass.json").read_text())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(json.loads(result.stdout)["blocked"])

    def test_comparison_blocks_new(self):
        result = gate((ROOT / "review.json").read_text(), "--baseline", "pass.json", "--gate", "new")
        self.assertEqual(result.returncode, 1, result.stderr)
        output = json.loads(result.stdout)
        self.assertTrue(output["blocked"])
        self.assertGreater(len(output["diff"]["added"]), 0)
        self.assertEqual(len(output["candidate_sha256"]), 64)

    def test_identical_known_findings_are_not_new(self):
        result = gate((ROOT / "review.json").read_text(), "--baseline", "review.json", "--gate", "new")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreater(json.loads(result.stdout)["diff"]["unchanged_count"], 0)

    def test_changed_rule_is_not_silently_ignored(self):
        candidate = json.loads((ROOT / "review.json").read_text())
        block = candidate["buckets"][0]["public_access_block"]
        block.update({k: k == "ignore_public_acls" for k in block})
        result = gate(json.dumps(candidate), "--baseline", "review.json", "--gate", "new")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("CG-001", [row["after"]["rule"] for row in json.loads(result.stdout)["diff"]["changed"]])

    def test_malformed_or_oversized_fail_closed(self):
        for raw in ('{"buckets":[],"buckets":[]}', " " * (4 * 1024 * 1024 + 1)):
            result = gate(raw)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertEqual(result.stdout, "")
