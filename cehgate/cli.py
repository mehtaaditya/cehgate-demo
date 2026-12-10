"""Run a complete scan and publish an atomic report referencing immutable evidence."""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from importlib.metadata import PackageNotFoundError, version
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from .events import emit
from uuid import uuid4

from . import adapters, inventory, legacy, waivers

SCANNERS = ("semgrep", "gitleaks", "osv", "trivy-iac", "trivy-image")
FAILURES = (
    inventory.ExpressionError,
    ValueError,
    OSError,
    KeyError,
    TypeError,
    AttributeError,
    subprocess.SubprocessError,
)


def policy_for(data, branch):
    keys = {
        "version",
        "defaults",
        "branches",
        "approvers",
        "require_sbom",
        "new_findings_only",
        "blocked_licenses",
        "unknown_license",
        "unknown_severity",
    }
    if not isinstance(data, dict) or set(data) - {"optional_scanners"} != keys or data["version"] != 2:
        raise ValueError("invalid v2 policy fields or version")
    optional = data.get("optional_scanners", [])
    if not isinstance(optional,list) or any(x not in SCANNERS for x in optional):
        raise ValueError("optional_scanners must list known security scanner names")
    if set(data["defaults"]) != set(SCANNERS):
        raise ValueError("set thresholds for all five scanners")
    for thresholds in [data["defaults"], *data["branches"].values()]:
        if (
            not isinstance(thresholds, dict)
            or set(thresholds) - set(SCANNERS)
            or any(v not in adapters.LEVELS for v in thresholds.values())
        ):
            raise ValueError("invalid scanner threshold")
    for key in ("new_findings_only", "require_sbom"):
        if type(data[key]) is not bool:
            raise ValueError(f"{key} requires a boolean")
    for key in ("blocked_licenses", "approvers"):
        if not isinstance(data[key], list) or not all(
            isinstance(v, str) and v.strip() for v in data[key]
        ):
            raise ValueError(f"{key} requires a list of names")
    for identifier in data["blocked_licenses"]:
        parsed = inventory.SPDX.parse(identifier, validate=True, strict=True)
        if (
            not parsed
            or str(parsed) != identifier
            or isinstance(parsed, (inventory.AND, inventory.OR))
        ):
            raise ValueError(
                "blocked_licenses requires canonical SPDX identifiers or WITH terms"
            )
    if (
        data["unknown_license"] not in {"allow", "block"}
        or data["unknown_severity"] not in adapters.LEVELS
    ):
        raise ValueError("invalid unknown-value policy")
    return data["defaults"] | data["branches"].get(branch, {})


def git(root, *args):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=90,
    ).stdout.strip()


@contextmanager
def checkout(root, commit, path):
    if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", commit or ""):
        raise ValueError("new-only mode requires a full trusted --base commit SHA")
    if git(root, "rev-parse", "--show-toplevel") != str(root):
        raise ValueError("--root must be the Git repository root for base comparison")
    git(root, "worktree", "add", "--detach", str(path), commit)
    try:
        yield path
    finally:
        git(root, "worktree", "remove", "--force", str(path))


def tool_versions():
    result = {}
    for name, args in (
        ("gitleaks", ["version"]),
        ("osv-scanner", ["--version"]),
        ("trivy", ["--version"]),
        ("syft", ["version", "-o", "json"]),
    ):
        try:
            text = subprocess.run(
                [name, *args], capture_output=True, text=True, check=True, timeout=15
            ).stdout
            result[name] = (
                json.loads(text)["version"] if name == "syft" else text.splitlines()[0]
            )
        except (OSError, ValueError, IndexError, KeyError, subprocess.SubprocessError):
            result[name] = None
    try:
        result["semgrep"] = version("semgrep")
    except PackageNotFoundError:
        result["semgrep"] = None
    return result


def inspect_tree(root, target, image, scope, temp, policy, run_id=None):
    target = target.resolve()
    target.relative_to(root)
    if not target.is_dir():
        raise ValueError("missing source directory")
    rows, runs, errors, bom = [], {}, {}, None
    temp.mkdir()
    for scanner in (*SCANNERS, "syft"):
        started = time.monotonic()
        out = temp / ("sbom.cdx.json" if scanner == "syft" else scanner + ".json")
        try:
            meta = {}
            if scanner in ("semgrep", "gitleaks"):
                batch = legacy.scan(scanner, target, root, out)
            elif scanner == "osv":
                batch, meta = adapters.osv(
                    target, root, out, policy["unknown_severity"]
                )
            elif scanner.startswith("trivy"):
                batch, meta = adapters.trivy(
                    scanner, target, root, out, image, scope, policy["unknown_severity"]
                )
            else:
                batch, bom = inventory.generate(target, root, out, policy)
            if scanner == "trivy-image":
                version_info = subprocess.run(
                    ["trivy", "version", "--format", "json"],
                    capture_output=True,
                    check=True,
                    timeout=15,
                )
                meta["database"] = json.loads(version_info.stdout).get(
                    "VulnerabilityDB", {}
                )
            runs[scanner] = dict(status="complete", matches=len(batch), **meta)
            rows.extend(batch)
        except FAILURES as exc:
            if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
                reason = "timeout"
            elif isinstance(exc, FileNotFoundError):
                reason = "missing_file_or_executable"
            elif isinstance(exc, (json.JSONDecodeError, KeyError, TypeError)):
                reason = "invalid_output"
            else:
                reason = "scanner_failure"
            runs[scanner] = {"status": "error", "reason": reason, "diagnostic": str(exc) or reason}
            if scanner not in policy.get("optional_scanners", []) and (
                scanner != "syft"
                or policy["require_sbom"]
                or policy["blocked_licenses"]
                or policy["unknown_license"] == "block"
            ):
                errors[scanner] = runs[scanner]["diagnostic"]
        emit("scanner_finished", run_id=run_id, scope=temp.name, scanner=scanner, status=runs[scanner]["status"],
             duration_ms=round((time.monotonic()-started)*1000), reason=runs[scanner].get("reason"))
    unique = {
        (r["fingerprint"], r["occurrence_id"], r["line"], r["column"]): r for r in rows
    }
    return list(unique.values()), runs, errors, bom


def decide(rows, base, thresholds, records):
    old = Counter(r["occurrence_id"] for r in base or [])
    current = Counter(r["occurrence_id"] for r in rows)
    waivers.apply(rows, records, datetime.now(timezone.utc))
    for row in rows:
        key = row["occurrence_id"]
        # An ambiguous match cannot prove an occurrence was already present.
        existing = bool(key and old[key] == current[key] == 1)
        row["change"] = (
            ("existing" if existing else "new") if base is not None else "full"
        )
        if row["scanner"] == "license":
            row["blocking"] = not row["waived"]
        else:
            meets = adapters.LEVELS.index(row["severity"]) >= adapters.LEVELS.index(
                thresholds[row["scanner"]]
            )
            row["blocking"] = meets and not row["waived"] and not existing
    groups = legacy.group(rows)
    by_location = {
        (r["fingerprint"], r["line"], r["column"], r["occurrence_id"]): r for r in rows
    }
    for finding in groups:
        for occ in finding["occurrences"]:
            row = by_location[
                finding["fingerprint"], occ["line"], occ["column"], occ["occurrence_id"]
            ]
            occ.update(change=row["change"], evidence=row.get("evidence", {}))
    return groups


def main():
    parser = argparse.ArgumentParser(prog="cehgate")
    scan = parser.add_subparsers(dest="command", required=True).add_parser("scan")
    scan.add_argument("target", type=Path)
    scan.add_argument("--root", type=Path, default=Path.cwd())
    scan.add_argument("--branch", required=True)
    scan.add_argument("--policy", type=Path, default=Path("policy.json"))
    scan.add_argument("--repository", default=os.getenv("GITHUB_REPOSITORY"))
    scan.add_argument("--waivers", type=Path)
    scan.add_argument("--report", type=Path, default=Path(".cehgate/report.json"))
    scan.add_argument("--image-archive", type=Path)
    scan.add_argument("--base-image-archive", type=Path)
    scan.add_argument("--image-name", default="service-image")
    scan.add_argument("--base", help="compare with this exact base commit")
    args = parser.parse_args()
    root, target = args.root.resolve(), args.target.resolve()
    uid = str(uuid4())
    report = dict(
        schema_version=3,
        run_id=uid,
        repository=args.repository or root.name,
        branch=args.branch,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        scanner_runs={},
        findings=[],
        blocking_fingerprints=[],
        waivers=[],
        errors=[],
        warnings=[],
        sbom=None,
        base_commit=args.base,
    )
    emit("scan_started", run_id=uid, branch=args.branch)
    try:
        policy = json.loads(args.policy.read_bytes())
        if isinstance(policy, dict) and policy.get("version") == 1:
            return legacy.main()
        thresholds = policy_for(policy, args.branch)
        report["tool_versions"] = tool_versions()
        records = waivers.load(args.waivers, args.repository, policy["approvers"])
        rel = target.relative_to(root)
        image = args.image_archive.resolve() if args.image_archive else None
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            rows, runs, errors, bom = inspect_tree(
                root, target, image, args.image_name, work / "head", policy, uid
            )
            report["scanner_runs"] = runs
            report["warnings"].extend(f"head: {k} unavailable" for k,v in runs.items() if v["status"]=="error" and k not in errors)
            report["errors"].extend(f"{k}: {v}" for k, v in errors.items())
            if bom:
                parent = args.report.parent / uid
                parent.mkdir(parents=True)
                dest = parent / "sbom.cdx.json"
                dest.write_bytes((work / "head" / dest.name).read_bytes())
                report["sbom"] = dict(bom, filename=f"{uid}/{dest.name}")
            try:
                report["checkout_commit"] = git(root, "rev-parse", "HEAD")
                report["target_dirty"] = bool(
                    git(root, "status", "--porcelain", "--", str(rel))
                )
                if bom:
                    report["sbom"]["target"].update(
                        checkout_commit=report["checkout_commit"],
                        dirty=report["target_dirty"],
                    )
            except subprocess.SubprocessError:
                report["checkout_commit"] = None
            base = None
            if args.base or policy["new_findings_only"]:
                try:
                    with checkout(root, args.base, work / "base") as other:
                        other_image = args.base_image_archive
                        if other_image:
                            other_image = other_image.resolve()
                        elif image:
                            other_image = other / image.relative_to(root)
                        base, base_runs, base_errors, _ = inspect_tree(
                            other,
                            other / rel,
                            other_image,
                            args.image_name,
                            work / "baseline",
                            policy, uid,
                        )
                        report["base_scanner_runs"] = base_runs
                        report["warnings"].extend(f"base: {k} unavailable" for k,v in base_runs.items() if v["status"]=="error" and k not in base_errors)
                        if not base_errors and all(r["trivy-image"]["status"]=="complete" for r in (runs,base_runs)) and base_runs["trivy-image"].get(
                            "database"
                        ) != runs["trivy-image"].get("database"):
                            raise ValueError("Trivy DB changed during comparison")
                        if base_errors:
                            raise ValueError(
                                "; ".join(f"{k}: {v}" for k, v in base_errors.items())
                            )
                except FAILURES as exc:
                    base = None
                    report["errors"].append(f"baseline: {exc}")
            report["findings"] = decide(rows, base, thresholds, records)
            report["waivers"] = records
            report["blocking_fingerprints"] = [
                f["fingerprint"]
                for f in report["findings"]
                if any(o["blocking"] for o in f["occurrences"])
            ]
    except FAILURES as exc:
        report["errors"].append(str(exc))
    verdict = (
        "ERROR"
        if report["errors"]
        else "FAIL"
        if report["blocking_fingerprints"]
        else "PASS"
    )
    report["verdict"] = verdict
    try:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", dir=args.report.parent, delete=False
        ) as tmp:
            json.dump(report, tmp, indent=2)
        os.replace(tmp.name, args.report)
    except OSError as exc:
        print(f"ERROR writing report: {exc}", file=sys.stderr)
        return 2
    print(
        f"{verdict} | {len(report['findings'])} findings | {len(report['blocking_fingerprints'])} blocking groups"
    )
    for f in report["findings"]:
        for o in f["occurrences"]:
            state = "WAIVED" if o["waived"] else "BLOCK" if o["blocking"] else "OPEN"
            print(
                f"{state} {o['change']} {f['severity']} {f['scanner']} {f['rule_id']} {f['path']} | {f['message']}"
            )
    for w in report["waivers"]:
        print(f"waiver {w['occurrence_id']}: {w['status']}")
    emit("scan_finished", run_id=uid, verdict=verdict, warnings=len(report["warnings"]), errors=len(report["errors"]))
    for warning in report["warnings"]:
        print("WARNING: "+warning)
    for e in report["errors"]:
        print(e)
    return {"ERROR": 2, "FAIL": 1, "PASS": 0}[verdict]
