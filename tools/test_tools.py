"""Synthetic end-to-end CLI examples; never touch a device or a real ROM."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parent
CHECKS = ["LAYOUT", "VINTF", "BOOT", "HARDWARE", "OTA", "RETURN"]


def run_cli(name, *args):
    return subprocess.run([sys.executable, "-IB", str(TOOLS / name), *map(str, args)],
                          capture_output=True, text=True, timeout=30)


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def row(role, content, coverage="OBSERVED", hash_available=True):
    return {"role": role, "logical_bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest() if hash_available else None,
            "coverage": coverage}


class TestCourseTools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_compare_selftest(self):
        result = run_cli("compare_receipts.py", "--self-test")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("7/7 PASS", result.stdout)

    def test_compare_three_receipts(self):
        x = write_json(self.root / "X.json", [row("ordinary.a", b"ab"), row("ordinary.b", b"1")])
        y = write_json(self.root / "Y.json", [row("ordinary.a", b"ab"), row("ordinary.b", b"2")])
        z = write_json(self.root / "Z.json", [row("ordinary.a", b"ab", hash_available=False)])
        result = run_cli("compare_receipts.py", x, y, z)
        self.assertEqual(result.returncode, 0, result.stderr)
        actual = {(e["pair"], e["role"]): e["status"] for e in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(actual, {("X/Y", "ordinary.a"): "SAME_BYTES", ("X/Y", "ordinary.b"): "DIFFERENT",
                                  ("X/Z", "ordinary.a"): "SAME_SIZE_UNVERIFIED", ("X/Z", "ordinary.b"): "UNKNOWN",
                                  ("Y/Z", "ordinary.a"): "SAME_SIZE_UNVERIFIED", ("Y/Z", "ordinary.b"): "UNKNOWN"})

    def test_compare_rejects_duplicate_json_key(self):
        x = self.root / "X.json"
        x.write_text('[{"role":"a","role":"b","logical_bytes":0,"coverage":"OBSERVED","sha256":null}]')
        y = write_json(self.root / "Y.json", [])
        result = run_cli("compare_receipts.py", x, y)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate JSON key", result.stderr)

    def test_compare_case_and_contradiction(self):
        observed = row("ordinary.a", b"ab")
        uppercase = dict(observed, sha256=observed["sha256"].upper())
        inconsistent = dict(observed, logical_bytes=3)
        x = write_json(self.root / "X.json", [observed])
        y = write_json(self.root / "Y.json", [uppercase])
        z = write_json(self.root / "Z.json", [inconsistent])
        result = run_cli("compare_receipts.py", x, y, z)
        self.assertEqual(result.returncode, 0, result.stderr)
        actual = {e["pair"]: e["status"] for e in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(actual, {"X/Y": "SAME_BYTES", "X/Z": "UNKNOWN", "Y/Z": "UNKNOWN"})

    def test_gate_selftest(self):
        result = run_cli("gate.py", "--selftest")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("11 invalid cases rejected", result.stdout)

    def fixture(self):
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        roles = {"system": "lab", "vendor": "lab", "ota": None}
        p = {"roles": roles, "groups": {"lab": {"limit": 16, "reserve": 4}}, "checks": CHECKS}
        entries = []
        for role, name, content, allocation in [("system", "system.img", b"abcd", 8),
                                                 ("vendor", "vendor.img", b"xyz", 4),
                                                 ("ota", "ota.zip", b"demo", 0)]:
            (artifacts / name).write_bytes(content)
            entries.append({"role": role,"path": name,"bytes": len(content),
                            "sha256": hashlib.sha256(content).hexdigest(),"allocated": allocation})
        pfile = write_json(self.root / "policy.json", p)
        manifest = {"artifacts": entries, "results": []}
        mfile = write_json(self.root / "manifest.json", manifest)
        rec = run_cli("gate.py", "--subject", pfile, mfile)
        self.assertEqual(rec.returncode, 0, rec.stderr)
        token = rec.stdout.strip()
        self.assertRegex(token, r"^[0-9a-f]{64}$")
        # These are artificial test receipts, not proof of any real hardware run.
        manifest["results"] = [{"id": k,"status": "PASS","subject": token,
                                "evidence": "SYNTHETIC TEST FIXTURE ONLY"} for k in CHECKS]
        write_json(mfile, manifest)
        return pfile, mfile, artifacts, manifest

    def test_gate_disk_fixture_and_corrupt_file(self):
        p, m, a, _ = self.fixture()
        result = run_cli("gate.py", p, m, a)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["allocated_by_group"], {"lab": 12})
        (a / "system.img").write_bytes(b"abce")
        result = run_cli("gate.py", p, m, a)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("size/SHA mismatch", result.stderr)

    def refresh_subject(self, p, m, data):
        # Synthetic receipts only: bind the fixture to its exact test inputs.
        write_json(m, data)
        rec = run_cli("gate.py", "--subject", p, m)
        self.assertEqual(rec.returncode, 0, rec.stderr)
        token = rec.stdout.strip()
        for result in data["results"]:
            result["subject"] = token
        write_json(m, data)

    def test_gate_accepts_uppercase_sha256(self):
        p, m, a, data = self.fixture()
        data["artifacts"][0]["sha256"] = data["artifacts"][0]["sha256"].upper()
        self.refresh_subject(p, m, data)
        result = run_cli("gate.py", p, m, a)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["allocated_by_group"], {"lab": 12})

    def test_gate_rejects_checks_object(self):
        p, m, a, data = self.fixture()
        policy = json.loads(p.read_text())
        policy["checks"] = dict.fromkeys(CHECKS, True)
        write_json(p, policy)
        self.refresh_subject(p, m, data)
        result = run_cli("gate.py", p, m, a)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checks must be a list", result.stderr)

    def test_gate_rejects_roles_list_with_diagnostic(self):
        p, m, a, _ = self.fixture()
        policy = json.loads(p.read_text())
        policy["roles"] = ["system", "vendor", "ota"]
        write_json(p, policy)
        result = run_cli("gate.py", p, m, a)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("roles must be a nonempty object", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_gate_rejects_missing_result(self):
        p, m, a, data = self.fixture()
        data["results"].pop()
        write_json(m, data)
        result = run_cli("gate.py", p, m, a)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing mandatory result", result.stderr)

    def test_gate_rejects_unknown(self):
        p, m, a, data = self.fixture()
        data["results"][0]["status"] = "NOT_RUN"
        write_json(m, data)
        result = run_cli("gate.py", p, m, a)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not PASS", result.stderr)

    def test_gate_rejects_symlink_outside_artifact_root(self):
        p, m, a, _ = self.fixture()
        outside = self.root / "outside.img"
        outside.write_bytes(b"abcd")
        (a / "system.img").unlink()
        (a / "system.img").symlink_to(outside)
        result = run_cli("gate.py", p, m, a)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not an artifact", result.stderr)

    def test_gate_rejects_duplicate_inode(self):
        p, m, a, data = self.fixture()
        (a / "vendor.img").unlink()
        os.link(a / "system.img", a / "vendor.img")
        data["artifacts"][1].update(bytes=4, sha256=data["artifacts"][0]["sha256"])
        write_json(m, data)
        result = run_cli("gate.py", p, m, a)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate artifact inode", result.stderr)


if __name__ == "__main__":
    unittest.main()
