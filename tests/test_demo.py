import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Demo(unittest.TestCase):
    def test_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            shutil.copytree(ROOT / "sample-service", work / "sample-service")
            source = work / "sample-service/src/server.js"
            original = source.read_text()

            def scan(expected, branch="main", env=None):
                args = [shutil.which("cehgate"), "scan", "sample-service",
                        "--policy", str(ROOT / "examples/policy-v1.json"), "--branch", branch]
                run = subprocess.run(args, cwd=work, capture_output=True, env=env)
                self.assertEqual(run.returncode, expected, (run.stdout, run.stderr))
                raw = (work / ".cehgate/report.json").read_text()
                self.assertNotIn("CEHPOINT_DEMO_", raw)
                report = json.loads(raw)
                self.assertEqual(report["verdict"], ["PASS", "FAIL", "ERROR"][expected])
                return report

            first = scan(1)
            self.assertEqual(len(first["blocking_fingerprints"]), 2)
            source.write_text("\n" + original)
            self.assertEqual(first["blocking_fingerprints"], scan(1)["blocking_fingerprints"])
            source.write_text(original.replace("CEHPOINT_DEMO_", "REMOVED_"))
            self.assertEqual(len(scan(0, "feature/demo")["findings"]), 1)
            self.assertEqual(len(scan(1)["blocking_fingerprints"]), 1)
            source.write_text(source.read_text().replace("'md5'", "'sha256'"))
            self.assertEqual(scan(0)["findings"], [])
            bin_dir = work / "bin"
            bin_dir.mkdir()
            (bin_dir / "gitleaks").symlink_to(shutil.which("gitleaks"))
            broken = scan(2, env={**os.environ, "PATH": str(bin_dir)})
            self.assertEqual(broken["scanner_runs"]["semgrep"]["status"], "error")

if __name__ == "__main__":
    unittest.main()
