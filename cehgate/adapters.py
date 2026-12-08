"""OSV and Trivy JSON adapters. Source and built-image scopes remain distinct."""

import hashlib
import json
from pathlib import Path
import subprocess

LEVELS = ("info", "low", "medium", "high", "critical")


def digest(parts):
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def finding(
    scanner, category, rule, path, severity, message, anchor, *, line=1, evidence=None
):
    group = digest([3, scanner, rule, path, anchor])
    return dict(
        scanner=scanner,
        category=category,
        rule_id=rule,
        path=path,
        severity=severity,
        message=message,
        fingerprint=group,
        occurrence_id=digest([group, anchor]),
        line=line or 1,
        column=1,
        evidence=evidence or {},
    )


def invoke(args, cwd, output, allowed=(0,)):
    p = subprocess.run(args, cwd=cwd, capture_output=True, timeout=300)
    if p.returncode not in allowed:
        raise ValueError(
            f"{args[0]} exited {p.returncode}; inspect the tool and its database connectivity"
        )
    return json.loads(output.read_bytes())


def cvss_level(value, fallback):
    if value in ("", None):
        return fallback
    score = float(value)
    if not 0 <= score <= 10:
        raise ValueError("invalid OSV severity score")
    for threshold, level in ((9, "critical"), (7, "high"), (4, "medium"), (0.1, "low")):
        if score >= threshold:
            return level
    return "info"


def osv(target, root, out, fallback):
    data = invoke(
        [
            "osv-scanner",
            "scan",
            "source",
            "--no-resolve",
            "--format",
            "json",
            "--output-file",
            str(out),
            "-r",
            ".",
        ],
        target,
        out,
        (0, 1),
    )
    rows = []
    for source in data["results"]:
        path = (
            (target / source["source"]["path"]).resolve().relative_to(root).as_posix()
        )
        for item in source["packages"]:
            package = item["package"]
            by_id = {v["id"]: v for v in item.get("vulnerabilities", [])}
            groups = list(item.get("groups", []))
            covered = {i for g in groups for i in g["ids"]}
            groups += [
                dict(ids=[i], aliases=v.get("aliases", []))
                for i, v in by_id.items()
                if i not in covered
            ]
            for group in groups:
                aliases = sorted(set(group["ids"] + group.get("aliases", [])))
                rule = next((i for i in aliases if i.startswith("CVE-")), aliases[0])
                pkg = [package["ecosystem"], package["name"]]
                rows.append(
                    finding(
                        "osv",
                        "dependency",
                        rule,
                        path,
                        cvss_level(group.get("max_severity"), fallback),
                        f"{package['name']} {package['version']}: {rule}",
                        pkg,
                        evidence=dict(package=package, aliases=aliases),
                    )
                )
    return rows, {}


def trivy(scanner, target, root, out, image, scope, fallback):
    image_scan = scanner == "trivy-image"
    if image_scan and (not image or not image.is_file()):
        raise ValueError("an existing --image-archive is required")
    cmd = (
        ["image", "--scanners", "vuln", "--input", str(image)]
        if image_scan
        else ["config", "."]
    )
    args = ["trivy", cmd[0], "--format", "json", "--output", str(out), *cmd[1:]]
    data = invoke(args, target, out)
    if data.get("SchemaVersion") != 2:
        raise ValueError("unsupported Trivy report")
    rows = []
    for result in data.get("Results") or []:
        if image_scan:
            for v in result.get("Vulnerabilities") or []:
                rule = v["VulnerabilityID"]
                anchor = [
                    scope,
                    result["Type"],
                    v["PkgName"],
                    v.get("PkgPath") or result["Target"],
                ]
                level = v["Severity"].lower()
                rows.append(
                    finding(
                        scanner,
                        "container",
                        rule,
                        scope,
                        level if level in LEVELS else fallback,
                        f"{v['PkgName']} {v['InstalledVersion']}: {rule}",
                        anchor,
                        evidence={
                            k: v[k]
                            for k in (
                                "PkgName",
                                "InstalledVersion",
                                "PkgPath",
                                "FixedVersion",
                            )
                            if k in v
                        },
                    )
                )
        else:
            path = (target / result["Target"]).resolve().relative_to(root).as_posix()
            for m in result.get("Misconfigurations") or []:
                if m.get("Status") != "FAIL":
                    continue
                meta = m.get("CauseMetadata", {})
                anchor = [
                    meta.get("Resource") or m.get("Message"),
                    meta.get("Provider"),
                    m["ID"],
                ]
                level = m["Severity"].lower()
                rows.append(
                    finding(
                        scanner,
                        "iac",
                        m["ID"],
                        path,
                        level if level in LEVELS else fallback,
                        m["Title"],
                        anchor,
                        line=meta.get("StartLine"),
                        evidence={"resource": anchor[0]},
                    )
                )
    meta = {"trivy": data.get("Trivy", {})}
    if image_scan:
        meta["image_id"] = data["Metadata"].get("ImageID")
        meta["repo_digests"] = data["Metadata"].get("RepoDigests", [])
    return rows, meta
