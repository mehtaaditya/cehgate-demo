"""Validate original Syft bytes and evaluate SPDX licence expressions."""

import hashlib
import json
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from license_expression import ExpressionError, AND, OR, get_spdx_licensing
from .adapters import finding, invoke

SPDX = get_spdx_licensing()


def permitted(expression, blocked):
    node = SPDX.parse(expression, validate=True, strict=True)
    if node is None:
        raise ValueError("empty expression")

    def visit(term):
        if isinstance(term, OR):
            return any(visit(child) for child in term.args)
        if isinstance(term, AND):
            return all(visit(child) for child in term.args)
        return (
            str(term) not in blocked
            and str(getattr(term, "license_symbol", term)) not in blocked
        )

    return visit(node)


def license_findings(doc, policy, path):
    rows = []
    stack = list(doc.get("components", []))
    while stack:
        c = stack.pop()
        stack.extend(c.get("components", []))
        if c["type"] in {"file", "data"}:
            continue
        expressions = [
            x.get("expression") or x.get("license", {}).get("id")
            for x in c.get("licenses", [])
        ]
        issues = []
        for expr in expressions or [None]:
            try:
                if not expr:
                    raise ValueError("undeclared")
                if not permitted(expr, policy["blocked_licenses"]):
                    issues.append(("blocked-license", expr))
            except (ValueError, TypeError, ExpressionError):
                if policy["unknown_license"] == "block":
                    issues.append(("unknown-license", expr or "undeclared"))
        for rule, expr in issues:
            pkg = c.get("purl") or c.get("bom-ref") or c["name"]
            rows.append(
                finding(
                    "license",
                    "license",
                    rule,
                    path,
                    "high",
                    f"{pkg}: {expr}",
                    [pkg, expr],
                    evidence={"package": pkg, "expression": expr},
                )
            )
    return rows


def generate(target, root, out, policy):
    doc = invoke(["syft", "scan", "dir:.", "-o", f"cyclonedx-json={out}"], target, out)
    raw = out.read_bytes()
    version = doc.get("specVersion")
    versions = {"1.6": SchemaVersion.V1_6, "1.7": SchemaVersion.V1_7}
    if doc.get("bomFormat") != "CycloneDX" or version not in versions:
        raise ValueError("expected a supported CycloneDX JSON document")
    if JsonStrictValidator(versions[version]).validate_str(raw.decode()):
        raise ValueError("CycloneDX schema validation failed")
    path = target.relative_to(root).as_posix()
    return license_findings(doc, policy, path), dict(
        format="CycloneDX",
        spec_version=version,
        sha256=hashlib.sha256(raw).hexdigest(),
        target={"type": "directory", "path": path},
    )
