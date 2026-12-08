# Day 2 policy and evidence contract

The evaluated policy and ledger must come from a trusted location. Defaults cover all five scanner IDs. A branch overrides only listed scanner thresholds. Severity comparison is inclusive. OSV groups use the maximum CVSS score and prefer a CVE alias as the normalized advisory. Unknown scanner severity maps to the policy's explicit unknown_severity value.

## Scope and identity

OSV identities use manifest path, ecosystem, package and canonical advisory. Trivy image findings use the logical image name, package type/name, installed location and advisory. Installed versions are evidence. These IDs persist across affected versions in the same scope, so a waiver with this scope can cover a subsequent affected version until expiry. Licence findings use the package identity, expression and source scope. IaC findings use the file, rule and scanner resource description. Identical scanner rows at the same occurrence and location collapse. A source manifest and an installed image package are separate remediation scopes even if the same CVE occurs in both.

JS and Python anchors hash structural context. Line moves alone preserve identity. A rename or edited context can create a new identity. Missing or ambiguous anchors are conservatively treated as new; an ambiguous waiver suppresses no occurrence. The bundled Semgrep rules are demonstration rules; Gitleaks enables its built-in rules plus the synthetic fixture rule.

## Baseline and decision order

Both revisions use this invocation's trusted policy, rules and installed tools. The CLI records the exact base SHA, both scanner completion sets, and the current checkout commit when known. A dirty working tree is identified separately. The image scanner records OCI image identity from Trivy and available repo digests. The CLI checks Trivy DB metadata across the two scans. OSV uses its live advisory service; it does not guarantee a frozen advisory snapshot. The action uses the PR target branch's policy.

1. Complete and normalize the current scan, including the source SBOM.
2. In new-only mode, scan the same relative source target and the corresponding image on the base. A completed base with policy violations is valid evidence. Missing commits, required image/data or scanner errors yield ERROR.
3. Compare occurrences before display grouping. Existing occurrences remain visible. The threshold applies to new ones, or all occurrences in full mode.
4. Evaluate all configured licence checks even on existing packages. CycloneDX file/data components are excluded; missing, free-text or unrecognized licences follow unknown_license. For SPDX OR one permitted alternative suffices. For AND all terms must be permitted. A blocked base licence also blocks a WITH expression; individual exceptions can be listed as exact WITH terms. Multiple separate licence entries are checked independently.
5. Apply only a matching, unique, approved waiver valid at scan time. Expired, future and unmatched records remain visible. Licence findings may be explicitly waived; new-only filtering alone cannot suppress them. Waivers never excuse incomplete inspection.
6. Required Syft failure, invalid inventory, or unavailable required baseline takes precedence over policy findings (ERROR). Otherwise any unwaived blocker yields FAIL; no blockers yields PASS. If SBOM generation is optional but licence checks need it, a missing SBOM still yields ERROR.

## Artifacts and trust

Syft writes into a fresh temporary directory. The CLI validates CycloneDX 1.6/1.7 against the official schemas bundled with cyclonedx-python-lib, calculates SHA-256, and writes the original bytes under a unique run directory. The report is atomically replaced only after its referenced artifact exists. An earlier scan's file cannot satisfy a later failed scan. The authenticated dashboard intake transports the original bytes as sbom_b64, verifies the hash, and stores them as a SQLite BLOB. A digest establishes byte equality; repository/runner authentication remains a separate responsibility.

Approvals use the protected file model from docs/waivers-v2.md. An allowlisted name in an untrusted PR file is insufficient proof of approval. Protect changes to the gate, workflow, policy, ledger, ignore files and scanner configuration through review.
