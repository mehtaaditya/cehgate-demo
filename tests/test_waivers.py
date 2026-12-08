"""End-to-end tests using both installed scanners and the installed CLI."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OccurrenceWaivers(unittest.TestCase):
    def test_scanner_locations_and_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            service = work / "sample-service"
            shutil.copytree(ROOT / "sample-service", service)
            src = service / "src/server.js"
            original = src.read_text()
            ledger = work / "ledger.json"
            policy = ROOT / "examples/policy-v1.json"
            command = ["cehgate", "scan", "sample-service", "--branch", "main", "--repository",
                       "example/sample", "--policy", str(policy)]
            def scan(code, waived=True):
                args = command + (["--waivers", str(ledger)] if waived else [])
                run = subprocess.run(args, cwd=work, capture_output=True)
                self.assertEqual(run.returncode, code, run.stdout + run.stderr)
                return json.loads((work / ".cehgate/report.json").read_bytes())
            def states(report):
                finding = next(f for f in report["findings"] if f["scanner"] == "semgrep")
                return [(o["waived"], o["blocking"]) for o in finding["occurrences"]]
            data = json.loads((ROOT/"examples/waivers.json").read_bytes())
            record = data["waivers"][0]
            now = datetime.now(timezone.utc)
            record["approved_at"] = (now - timedelta(days=2)).isoformat()
            record["expires_at"] = (now + timedelta(days=5)).isoformat()
            def save():
                ledger.write_text(json.dumps(data))
            save()
            self.assertEqual(states(scan(1)), [(True,False)])  # token still blocks
            clean_token = original.replace("CEHPOINT_DEMO_", "REMOVED_")
            src.write_text("\n\n" + clean_token.replace("digest =", "digest    ="))
            self.assertEqual(states(scan(0)), [(True,False)])
            call = "const digest = crypto.createHash('md5').update('demo').digest('hex');"
            src.write_text(clean_token + "\nfunction createSession() { " + call + " }\n")
            self.assertEqual(states(scan(1)), [(True,False),(False,True)])
            # Two legal block-scoped declarations with identical anchors inside the module.
            src.write_text(clean_token + "\n{ " + call + " }\n")
            ambiguous = scan(1)
            self.assertEqual(states(ambiguous), [(False,True),(False,True)])
            self.assertEqual(ambiguous["waivers"][0]["status"], "ambiguous")
            src.write_text(clean_token)
            record["expires_at"] = (now - timedelta(hours=1)).isoformat()
            save()
            self.assertEqual(scan(1)["waivers"][0]["status"], "expired")
            record["approver"] = "unknown-user"
            save()
            self.assertEqual(scan(2)["verdict"], "ERROR")

if __name__ == "__main__":
    unittest.main()
