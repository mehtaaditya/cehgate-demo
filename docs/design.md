# Day 1 design (archived)

For the implemented v2 waiver contract and schema changes, read [Occurrence-level waivers](waivers-v2.md).

## Run and finding contract

The CLI scans a directory inside a declared repository root. The checked-in example in `examples/day1-report.json` is an actual run. The CLI writes a new complete JSON document by atomic replacement. A reader can always parse the last completed write. Use separate report paths for parallel jobs.

| Run field | Meaning |
|---|---|
| schema_version | Integer report format version, initially 1 |
| branch, scanned_at | Named policy branch and UTC report timestamp |
| scanner_runs | Per tool, completion state and raw match count on success |
| findings | Normalized and grouped observations, including below-threshold items |
| blocking_fingerprints | IDs that met this run's effective thresholds |
| verdict, errors | Overall decision and operational diagnostics |

| Finding field | Meaning |
|---|---|
| scanner, category, rule_id | Tool, finding family and scanner rule identifier |
| fingerprint | Lowercase SHA-256 hex digest of the versioned grouping key |
| severity | info, low, medium, high or critical |
| path, lines | POSIX repository-relative file path and sorted distinct 1-based line numbers |
| message | Rule description suitable for a developer |

Gitleaks reports are requested with redaction. Only rule metadata and location enter the durable report. Raw reports live in a temporary directory for one invocation. The dashboard ingestion design adds authenticated repository identity and commit SHA from CI to this local report.

## Deduplication

Version 1 groups a rule's observations per file. Hash the compact UTF-8 JSON array [1, scanner, rule_id, path] using SHA-256. Preserve all distinct lines in the group. Two matches of one rule in a file count as one finding with two locations. Changing a line number, message or severity preserves identity. Moving a file changes identity. Different tools retain distinct identities in this version. One rule has one severity in the bundled ruleset.

For dependency scans, use a separate versioned key based on advisory identity (resolve CVE/GHSA aliases), package ecosystem, name, installed version and affected manifest or image. Preserve reporting tools as evidence. Pin the fingerprint version for comparisons and migrate baselines explicitly.

## Policy language and evaluation

The three top-level keys in policy.json are required. Branch names match exactly and their per-tool thresholds override defaults. Severity order is info < low < medium < high < critical. Equality blocks. The bundled Semgrep ERROR maps to high, WARNING to medium and INFO to info. The bundled synthetic secret rule maps to critical.

Run every enabled tool. A missing executable, timeout, invalid scanner output, scanner error or invalid policy produces ERROR (2). A complete scan with at least one blocking finding produces FAIL (1). A complete scan with no blockers produces PASS (0). A report write failure yields exit 2. CI should always check that invocation's exit code.

Future policy fields cover required SBOM, blocked SPDX license expressions and new-findings-only. Day 1 rejects unknown keys. When implemented, require an SBOM generated for this exact scan before testing licenses. Compare new findings with a successful scan of the trusted base revision. A missing required baseline or SBOM yields ERROR. Evaluate PRs against the target branch using trusted rules and policy.

## Waiver model for the next milestone

A proposed waiver contains repository identity, an exact fingerprint, scope, a nonempty reason and ticket, requester, approver, approval timestamp and UTC expiry. File-backed changes require protected code-owner review. Dashboard-backed changes require an authenticated authorized approver. Record the actual review identity and disallow self-approval. Evaluate only approved records from a trusted source.

Compute active status at scan time. Approval must already have taken effect, and now must be strictly before expiry. At expiry mark the waiver expired, display it, and evaluate the finding normally. Active waivers leave findings visible and suppress the matching blocking decision. They cannot override operational errors.

Day 1's grouping key is intentionally file-wide. Before enabling occurrence-specific waivers, add a stable occurrence identifier based on a non-secret symbol or structural anchor. Never automatically convert a waiver for one occurrence into approval for subsequent matches elsewhere in the file. The first CLI does not accept waivers.
