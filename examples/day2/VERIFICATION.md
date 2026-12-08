# Recorded Day 2 checks

The adjacent report, SARIF and CycloneDX file come from the same full scan of the owned sample. The example approver ledger was active when the scan ran.

| Check | Observed result |
|---|---|
| Full scan | FAIL. 28 groups: 1 Semgrep, 1 Gitleaks, 4 OSV, 18 Trivy IaC and 4 Trivy image. Eight groups blocked, and the MD5 occurrence was waived. |
| Exact same source and image on both revisions | PASS. All 28 occurrences were existing; no licence violation. |
| Existing target gains the vulnerable npm dependency while image remains constant | FAIL. Two high OSV groups blocked as new; the four image groups remained existing. |
| Original MD5 call moves and a second call is added | Only the new call blocked under the main branch threshold. |
| An existing package's MIT licence is added to the test denylist | FAIL even in new-only mode. MIT is permitted by the shipped default policy. |
| Syft fails on a previously scanned target | ERROR. The new report's SBOM reference is null. |
| Dashboard stores the generated SBOM | HTTP download SHA-256 matched the source file. Modified bytes were rejected at intake. |

Advisories can change. Compare scan verdicts and scope when rerunning, rather than expecting these counts forever. GitHub-hosted uploads, PR comments and branch protection require a live workflow run in the consuming repository.
