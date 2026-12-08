"""Local security gate for the Day 1 demo."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid
from . import waivers

RULES = Path(__file__).parent / "rules"
SCANNERS = {"semgrep", "gitleaks"}
LEVELS = ("info", "low", "medium", "high", "critical")


def read_thresholds(path, branch):
    policy = json.loads(path.read_text())
    if not isinstance(policy, dict) or set(policy) - {"version", "defaults", "branches", "approvers"} or policy.get("version") != 1 or not {"defaults","branches"} <= policy.keys():
        raise ValueError("expected version 1, defaults and branches")
    defaults = policy["defaults"]
    if not isinstance(defaults, dict) or set(defaults) != SCANNERS:
        raise ValueError("defaults must set both scanner thresholds")
    branches = policy["branches"]
    if not isinstance(branches, dict):
        raise ValueError("branches must contain named overrides")
    for section in [defaults, *branches.values()]:
        if not isinstance(section, dict) or set(section) - SCANNERS:
            raise ValueError("invalid scanner threshold map")
        if any(level not in LEVELS for level in section.values()):
            raise ValueError("invalid severity threshold")
    approvers = policy.get("approvers", [])
    if not isinstance(approvers, list) or not all(isinstance(a, str) for a in approvers):
        raise ValueError("invalid approver list")
    return defaults | branches.get(branch, {}), approvers


def scan(scanner, target, root, scratch):
    if scanner == "semgrep":
        args = ["semgrep", "scan", "--config", str(RULES / "sast.yml"),
                "--no-rewrite-rule-ids", "--metrics=off", "--disable-version-check",
                "--strict", "--json", "--output", str(scratch), "."]
    else:
        args = ["gitleaks", "dir", ".", "--config", str(RULES / "secrets.toml"),
                "--redact=100", "--exit-code", "10", "--report-format", "json",
                "--report-path", str(scratch)]
    run = subprocess.run(args, cwd=target, capture_output=True, timeout=120)
    allowed = {0} if scanner == "semgrep" else {0, 10}
    if run.returncode not in allowed:
        raise ValueError(f"scanner exited {run.returncode}")
    data = json.loads(scratch.read_bytes())
    if scanner == "semgrep":
        if data["errors"]:
            raise ValueError("Semgrep reported scan errors")
        rows = data["results"]
    else:
        rows = data
    if not isinstance(rows, list):
        raise ValueError("expected a JSON findings array")
    if scanner == "gitleaks" and bool(rows) != (run.returncode == 10):
        raise ValueError("Gitleaks status disagrees with its findings")
    findings = []
    trees = {}
    parser = waivers.Parser(waivers.JS)
    for row in rows:
        if scanner == "semgrep":
            rule, file, line = row["check_id"], row["path"], row["start"]["line"]
            severity = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}[row["extra"]["severity"]]
            category, message = "sast", row["extra"]["message"]
        else:
            rule, file, line = row["RuleID"], row["File"], row["StartLine"]
            category, severity, message = "secret", "critical", row["Description"]
        path = (target / file).resolve().relative_to(root).as_posix()
        key = json.dumps([1, scanner, rule, path], separators=(",", ":"))
        group_id = hashlib.sha256(key.encode()).hexdigest()
        column = row["start"]["col"] if scanner == "semgrep" else row["StartColumn"]
        identity = None
        if Path(path).suffix in {".js", ".cjs", ".mjs", ".jsx"}:
            if path not in trees:
                source = (root / path).read_bytes()
                trees[path] = (parser.parse(source), source.splitlines(keepends=True))
            tree, lines = trees[path]
            if scanner == "semgrep":
                offset = row["start"]["offset"]
            else:
                offset = sum(map(len, lines[:line - 1])) + column - 1
            identity = waivers.occurrence_id(tree, offset, group_id, scanner == "gitleaks")
        if Path(path).suffix == ".py":
            from .python_identity import occurrence
            identity = occurrence((root/path).read_bytes(),line,column,group_id,scanner=="gitleaks")
        findings.append(dict(fingerprint=group_id, occurrence_id=identity,
                             category=category, scanner=scanner, rule_id=rule,
                             path=path, line=line, column=column, severity=severity, message=message))
    return findings


def group(rows):
    groups = {}
    for row in rows:
        if row["fingerprint"] not in groups:
            fields = ("fingerprint", "category", "scanner", "rule_id", "severity", "message", "path")
            groups[row["fingerprint"]] = {**{key: row[key] for key in fields}, "occurrences": []}
        groups[row["fingerprint"]]["occurrences"].append(
            {key: row[key] for key in ("occurrence_id", "line", "column", "waived", "blocking")})
    for finding in groups.values():
        finding["occurrences"].sort(key=lambda o: (o["line"], o["column"]))
        finding["lines"] = sorted({o["line"] for o in finding["occurrences"]})
    return sorted(groups.values(), key=lambda f: (-LEVELS.index(f["severity"]), f["path"], f["rule_id"]))


def main():
    parser = argparse.ArgumentParser(prog="cehgate")
    command = parser.add_subparsers(dest="command", required=True).add_parser("scan")
    command.add_argument("target", type=Path)
    command.add_argument("--root", type=Path, default=Path.cwd())
    command.add_argument("--branch", required=True)
    command.add_argument("--policy", type=Path, default=Path("policy.json"))
    command.add_argument("--report", type=Path, default=Path(".cehgate/report.json"))
    command.add_argument("--waivers", type=Path, help="trusted, reviewed JSON ledger")
    command.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY"))
    args = parser.parse_args()
    root, target = args.root.resolve(), args.target.resolve()
    errors, runs, rows = [], {}, []
    findings, blocking, records = [], [], []
    try:
        target.relative_to(root)
        if not target.is_dir():
            raise ValueError("scan target must be a directory")
        thresholds, approvers = read_thresholds(args.policy, args.branch)
        records = waivers.load(args.waivers, args.repository, approvers)
        with tempfile.TemporaryDirectory() as directory:
            for scanner in sorted(SCANNERS):
                try:
                    batch = scan(scanner, target, root, Path(directory) / f"{scanner}.json")
                    rows.extend(batch)
                    runs[scanner] = {"status": "complete", "matches": len(batch)}
                except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
                    runs[scanner] = {"status": "error"}
                    errors.append(f"{scanner}: {exc}")
        rows = list({(r["fingerprint"], r["line"], r["column"]): r for r in rows}.values())
        waivers.apply(rows, records, datetime.now(timezone.utc))
        for row in rows:
            row["blocking"] = not row["waived"] and LEVELS.index(row["severity"]) >= LEVELS.index(thresholds[row["scanner"]])
        findings = group(rows)
        blocking = [f["fingerprint"] for f in findings if any(o["blocking"] for o in f["occurrences"])]
    except (OSError, ValueError, TypeError) as exc:
        errors.append(str(exc))
    verdict = "ERROR" if errors else "FAIL" if blocking else "PASS"
    report = dict(schema_version=2, run_id=str(uuid.uuid4()), repository=args.repository or root.name, waivers=records, branch=args.branch, scanned_at=datetime.now(timezone.utc).isoformat(),
                  scanner_runs=runs, findings=findings, blocking_fingerprints=blocking, errors=errors,
                  verdict=verdict)
    try:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", dir=args.report.parent, delete=False) as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
        os.replace(stream.name, args.report)
    except OSError as exc:
        print(f"ERROR writing report: {exc}", file=sys.stderr)
        return 2
    print(f"{verdict}  {args.branch} | {len(findings)} unique findings | {len(blocking)} blocking")
    for f in findings:
        lines = ",".join(map(str, f["lines"]))
        print(f'{f["severity"].upper():8} {f["scanner"]:8} {f["rule_id"]:16} {f["path"]}:{lines}')
        for o in f["occurrences"]:
            state = "WAIVED" if o["waived"] else "BLOCK" if o["blocking"] else "OPEN"
            print(f'  {o["line"]}:{o["column"]} {state} {o["occurrence_id"] or "ineligible"}')
    for waiver in records:
        print(f'waiver {waiver["occurrence_id"]}: {waiver["status"]} (expires {waiver["expires_at"]})')
    for error in errors:
        print(error, file=sys.stderr)
    return {"PASS": 0, "FAIL": 1, "ERROR": 2}[verdict]
