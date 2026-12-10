"""Convert a gate report to SARIF and a PR-safe counts-only summary."""
import argparse
import re
import os
import json
from pathlib import Path
from urllib.parse import quote


def convert(report):
    results = []
    for finding in report["findings"]:
        for occurrence in finding["occurrences"]:
            result = {
                "ruleId": finding["rule_id"],
                "level": "error" if occurrence["blocking"] else "warning",
                "message": {"text": finding["message"]},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(finding["path"])},
                    "region": {"startLine": occurrence["line"]},
                }}],
            }
            if occurrence["waived"]:
                result["suppressions"] = [{"kind": "external", "status": "accepted"}]
            results.append(result)
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Cehgate", "version": "0.5.0"}},
        "invocations": [{"executionSuccessful": report["verdict"] != "ERROR"}],
        "results": results,
    }]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory
    report = json.loads((directory / "report.json").read_bytes())
    if os.environ.get("GITHUB_ACTIONS") == "true":
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        pr = event.get("pull_request", {})
        ci = dict(event=os.environ["GITHUB_EVENT_NAME"], run_id=int(os.environ["GITHUB_RUN_ID"]),
                  number=int(os.environ["GITHUB_RUN_NUMBER"]), attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]), pr=event.get("number"),
                  source_branch=os.environ.get("GITHUB_HEAD_REF") or os.environ["GITHUB_REF_NAME"],
                  commit=report.get("checkout_commit") or os.environ["GITHUB_SHA"],
                  head_sha=pr.get("head",{}).get("sha"), base_sha=pr.get("base",{}).get("sha"))
        report["ci"] = ci
        (directory/"report.json").write_text(json.dumps(report,indent=2))
    (directory / "results.sarif").write_text(json.dumps(convert(report)))
    occurrences = [o for f in report["findings"] for o in f["occurrences"]]
    lines = [f'### Cehgate · {report["verdict"]}', '',
             '| Unique findings | Occurrences | Blocking | Waived |',
             '| --: | --: | --: | --: |',
             f'| {len(report["findings"])} | {len(occurrences)} | {sum(o["blocking"] for o in occurrences)} | {sum(o["waived"] for o in occurrences)} |']
    def safe(value):
        return re.sub(r"[^a-zA-Z0-9./:_ -]", "_", str(value))[:180]
    blockers = [(f,o) for f in report["findings"] for o in f["occurrences"] if o["blocking"]]
    if blockers:
        lines.extend(["", "Blocking findings (first five):", ""])
        for f,o in blockers[:5]:
            lines.append(f'- {safe(f["severity"])} · `{safe(f["rule_id"])}` · `{safe(f["path"])}:{o["line"]}`')
    if "ci" in report:
        lines.append(f'\n[Open workflow run](https://github.com/{report["repository"]}/actions/runs/{report["ci"]["run_id"]})')
    lines.append("")
    for tool, run in sorted(report["scanner_runs"].items()):
        lines.append(f'- {tool} · {run["status"]}')
    for warning in report.get("warnings", []):
        lines.append("Coverage warning: " + safe(warning))
    if report["verdict"] == "ERROR":
        lines.append('Inspection incomplete. See the report artifact for diagnostics.')
    (directory / "summary.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
