import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import cloudguard

ROOT = Path(__file__).resolve().parent


class CloudGuardTest(unittest.TestCase):
    def setUp(self):
        self.good = json.loads((ROOT / "pass.json").read_text(encoding="utf-8"))

    def test_compliant_snapshot(self):
        self.assertEqual(cloudguard.evaluate(self.good),
                         {"bucket_count": 1, "finding_count": 0, "findings": []})

    def test_all_rules(self):
        bucket = self.good["buckets"][0]
        bucket.update(versioning=False, tls_only=False, access_logging=False,
                      default_encryption="UNKNOWN")
        bucket["public_access_block"]["ignore_public_acls"] = False
        findings = cloudguard.evaluate(self.good)["findings"]
        self.assertEqual([item["rule"] for item in findings],
                         ["CG-001", "CG-002", "CG-003", "CG-004", "CG-005"])
        self.assertIn("ignore_public_acls", findings[0]["message"])

    def test_empty_inventory_rejected(self):
        with self.assertRaises(ValueError):
            cloudguard.evaluate({"buckets": []})

    def test_duplicate_buckets_rejected(self):
        self.good["buckets"].append(copy.deepcopy(self.good["buckets"][0]))
        with self.assertRaises(ValueError):
            cloudguard.evaluate(self.good)

    def test_string_and_integer_are_not_booleans(self):
        for invalid in ("false", 1):
            with self.subTest(value=invalid):
                self.good["buckets"][0]["tls_only"] = invalid
                with self.assertRaises(ValueError):
                    cloudguard.evaluate(self.good)

    def test_missing_public_flag_rejected(self):
        del self.good["buckets"][0]["public_access_block"]["block_public_policy"]
        with self.assertRaises(ValueError):
            cloudguard.evaluate(self.good)

    def test_cli_statuses_and_machine_readable_output(self):
        for file, status, count in (("pass.json", 0, 0), ("review.json", 1, 3)):
            with self.subTest(file=file):
                proc = subprocess.run([sys.executable, str(ROOT / "cloudguard.py"),
                                       str(ROOT / file)],
                                      capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, status, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["finding_count"], count)

    def test_cli_duplicate_json_properties_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.json"
            path.write_text('{"buckets":[],"buckets":[]}', encoding="utf-8")
            proc = subprocess.run([sys.executable, str(ROOT / "cloudguard.py"), str(path)],
                                  capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Duplicate JSON property", proc.stderr)


if __name__ == "__main__":
    unittest.main()
