import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from cehgate import adapters, waivers
from cehgate.cli import decide, policy_for

ROOT = Path(__file__).resolve().parents[1]


class PolicyApprovals(unittest.TestCase):
    def test_repo_scoped_dependency_waiver_and_expiry(self):
        policy = json.loads((ROOT / "policy.json").read_bytes())
        thresholds = policy_for(policy, "main")
        row = adapters.finding(
            "osv",
            "dependency",
            "DEMO-advisory",
            "package-lock.json",
            "high",
            "Test dependency",
            ["npm", "example"],
        )
        now = datetime.now(timezone.utc)
        record = dict(
            repository="owner/app",
            occurrence_id=row["occurrence_id"],
            approver="security-maintainer",
            requester="app-owner",
            reason="Test fixture, DEMO-1",
            approved_at=(now - timedelta(days=2)).isoformat(),
            expires_at=(now + timedelta(days=1)).isoformat(),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "waivers.json"

            def evaluate(repo):
                path.write_text(json.dumps({"version": 1, "waivers": [record]}))
                records = waivers.load(path, repo, policy["approvers"])
                findings = decide([copy.deepcopy(row)], None, thresholds, records)
                return records, findings[0]["occurrences"][0]["blocking"]

            self.assertFalse(evaluate("owner/app")[1])
            self.assertTrue(evaluate("other/app")[1])
            record["expires_at"] = now.isoformat()
            records, blocked = evaluate("owner/app")
            self.assertTrue(blocked)
            self.assertEqual(records[0]["status"], "expired")
            record["requester"] = record["approver"]
            with self.assertRaises(ValueError):
                evaluate("owner/app")

    def test_branch_threshold_override(self):
        policy = json.loads((ROOT / "policy.json").read_bytes())
        self.assertEqual(policy_for(policy, "develop")["semgrep"], "critical")
        self.assertEqual(policy_for(policy, "main")["semgrep"], "high")
        self.assertEqual(policy_for(policy, "develop")["osv"], "high")
