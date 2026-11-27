from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "taskisolation", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_check_outputs_json_and_violation_exit_code(self):
        path = ROOT / "examples" / "isolation_violation.json"
        proc = self.run_cli("check", str(path))
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        self.assertFalse(report["safety"]["ok"])
        self.assertEqual(report["command"], "check")

    def test_check_fair_example_exit_zero(self):
        path = ROOT / "examples" / "unfair_cycle.json"
        proc = self.run_cli("check", str(path))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])

    def test_repair_json_cli(self):
        path = ROOT / "examples" / "isolation_violation.json"
        proc = self.run_cli("repair", str(path), "--compact")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["repair_found"])
        self.assertEqual(report["selected_checkpoints"], ["cp_deny_mallory_approve"])

    def test_wrapper_scripts_accept_plain_path(self):
        path = ROOT / "examples" / "unfair_cycle.json"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "check.py"), str(path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])

    def test_invalid_json_returns_json_error_and_code_two(self):
        bad = ROOT / ".runtime-tmp-bad.json"
        bad.write_text("{not json", encoding="utf-8")
        try:
            proc = self.run_cli("check", str(bad))
            self.assertEqual(proc.returncode, 2)
            report = json.loads(proc.stdout)
            self.assertFalse(report["ok"])
            self.assertEqual(report["error_type"], "InputError")
        finally:
            bad.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
