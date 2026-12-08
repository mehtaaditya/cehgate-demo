import base64
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

from cehgate import inventory
from cehgate.dashboard import store

ROOT = Path(__file__).resolve().parents[1]


class DayTwo(unittest.TestCase):
    def test_licence_expressions(self):
        denied = ["GPL-3.0-only"]
        self.assertTrue(inventory.permitted("MIT OR GPL-3.0-only", denied))
        self.assertFalse(inventory.permitted("MIT AND GPL-3.0-only", denied))
        policy = {"unknown_license": "block", "blocked_licenses": denied}
        doc = {
            "components": [
                {
                    "name": "x",
                    "type": "library",
                    "licenses": [{"license": {"id": "NOASSERTION"}}],
                }
            ]
        }
        self.assertEqual(
            inventory.license_findings(doc, policy, "src")[0]["rule_id"],
            "unknown-license",
        )

    def test_base_policy_and_artifact(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            for name in ("sample-service", "fixtures"):
                shutil.copytree(ROOT / name, work / name)
            policy = json.loads((ROOT / "policy.json").read_bytes())
            target = work / "policy.json"
            target.write_text(json.dumps(policy))

            def git(*args):
                return subprocess.check_output(
                    [
                        "git",
                        "-c",
                        "user.name=Test",
                        "-c",
                        "user.email=test@localhost",
                        *args,
                    ],
                    cwd=work,
                    text=True,
                ).strip()

            git("init", "-q", "-b", "main")
            git("add", ".")
            git("commit", "-qm", "base sample")
            base = git("rev-parse", "HEAD")
            source = work / "sample-service/src/server.js"
            source.write_text(
                "\n"
                + source.read_text()
                + "\nfunction another() { return crypto.createHash('md5'); }\n"
            )
            cmd = [
                "cehgate",
                "scan",
                "sample-service",
                "--branch",
                "main",
                "--repository",
                "example/sample",
                "--image-archive",
                "fixtures/sample-image.tar.gz",
                "--base",
                base,
                "--report",
                "result/report.json",
            ]
            # Full base and current scans run all tools. A blocked MIT licence is existing but still blocks.
            policy["blocked_licenses"].append("MIT")
            target.write_text(json.dumps(policy))
            run = subprocess.run(cmd, cwd=work, capture_output=True)
            self.assertEqual(run.returncode, 1, run.stderr)
            report = json.loads((work / "result/report.json").read_bytes())
            self.assertEqual(report["errors"], [])
            occ = [
                o
                for f in report["findings"]
                if f["scanner"] == "semgrep"
                for o in f["occurrences"]
            ]
            self.assertEqual(
                [(o["change"], o["blocking"]) for o in occ],
                [("existing", False), ("new", True)],
            )
            self.assertTrue(
                any(
                    f["scanner"] == "license"
                    and f["occurrences"][0]["blocking"]
                    and f["occurrences"][0]["change"] == "existing"
                    for f in report["findings"]
                )
            )
            raw = (work / "result" / report["sbom"]["filename"]).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), report["sbom"]["sha256"])
            envelope = json.loads(
                subprocess.check_output(
                    ["python", str(ROOT / "action/payload.py"), str(work / "result")]
                )
            )
            db = sqlite3.connect(":memory:")
            db.execute(
                "CREATE TABLE runs(id TEXT PRIMARY KEY,at TEXT,report TEXT,sbom TEXT)"
            )
            store(db, envelope["report"], base64.b64decode(envelope["sbom_b64"]))
            self.assertEqual(db.execute("SELECT sbom FROM runs").fetchone()[0], raw)
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                store(db, report, raw + b" ")
            # A subsequent failed Syft run cannot claim the previous artifact.
            import os

            tools = work / "bin"
            tools.mkdir()
            syft = tools / "syft"
            syft.write_text("#!/bin/sh\nexit 7\n")
            syft.chmod(0o755)
            args = cmd.copy()
            del args[args.index("--base") : args.index("--base") + 2]
            env = dict(os.environ, PATH=str(tools) + ":" + os.environ["PATH"])
            failed = subprocess.run(args, cwd=work, capture_output=True, env=env)
            self.assertEqual(failed.returncode, 2, failed.stderr)
            report = json.loads((work / "result/report.json").read_bytes())
            self.assertIsNone(report["sbom"])
            self.assertEqual(report["scanner_runs"]["syft"]["status"], "error")
