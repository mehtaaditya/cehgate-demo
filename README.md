# Cehgate 0.5.0 · packaged security gate

Start with [Day 4 installation and tests](TEST-DAY4.md) for the Docker CLI and password-protected Compose dashboard.


One CLI scans source and a built image, evaluates branch policy and emits one verdict. Source checks cover Semgrep, Gitleaks, OSV-Scanner and Trivy misconfiguration rules. Trivy separately scans a Docker image archive. Syft inventories the source directory as CycloneDX JSON. The image archive supplied with this project is for static inspection.

For the two-repository GitHub setup, scoped upload tokens, rotation, and live acceptance demo, follow [Day 3 setup](docs/day3.md). The dashboard keeps PRs, branch pushes, manual runs and local imports in separate views.

## Install (Ubuntu or WSL, Linux x86-64)

Start in the extracted project directory. Use Python 3.12, git, curl, tar, sha256sum and an internet connection for initial installs, vulnerability data and OSV lookups.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install . semgrep==1.188.0
bash scripts/install-tools.sh "$VIRTUAL_ENV/bin"
cehgate scan --help
```

The installer checks upstream SHA-256 lists and installs Gitleaks 8.30.1, OSV-Scanner 2.7.1, Trivy 0.77.0 and Syft 1.57.2. All source and image fixtures are included. No Docker daemon or running service is required to run the demo.

## Full scan

```bash
cehgate scan sample-service --repository example/sample --branch main \
  --image-archive fixtures/sample-image.tar.gz --waivers examples/waivers.json
echo "$?"
```

The demo returns 1. Open `.cehgate/report.json`. Its `sbom.filename` points to the unique run's original SBOM under the report directory. Look at `scanner_runs`, `findings[].occurrences[]`, `waivers`, and `errors`. Exit 0 = PASS, 1 = policy FAIL, 2 = inspection ERROR. A changing advisory feed can change the finding count. The example waiver expires 2027-01-01 UTC.

For your own service pass its source directory and its own built Docker archive (for example, produced by docker save). Set --image-name to a stable service identifier. Keep report output outside the scan target when possible. Establish a fixed target and image scope for each dashboard repository/branch series.

## Compare against a real base revision

A Git clone is required for this mode. For an extracted ZIP, first initialize Git and commit the extracted source and image fixture on your own base branch. In a working repository:

```bash
git fetch origin main
cehgate scan sample-service --repository example/sample --branch main \
  --image-archive fixtures/sample-image.tar.gz --base "$(git rev-parse origin/main)"
```

--branch chooses thresholds. --base selects new-only comparison. Use the exact PR base SHA in CI. A trusted policy can mandate new-only mode by setting new_findings_only to true. The CLI creates a detached temporary worktree, scans it with the same policy/tools and removes it. An archive stored in Git is located by the same relative path on the base revision. For CI-built archives outside Git, pass --base-image-archive as well; your build workflow must establish image-to-commit provenance. See [policy semantics](docs/day2-policy.md).

## Verify the original SBOM and run the dashboard

```bash
report=.cehgate/report.json
bom=".cehgate/$(jq -r .sbom.filename "$report")"
echo "$(jq -r .sbom.sha256 "$report")  $bom" | sha256sum -c -
cehgate-dashboard import "$report" --sbom "$bom"
cehgate-dashboard set-password
cehgate-dashboard serve
```

Open http://127.0.0.1:8765. To explore before installing scanner binaries, use the same commands with report=examples/day2/report.json and resolve the filename relative to examples/day2. A digest mismatch rejects the import. Downloading that run's SBOM returns the exact bytes the CLI evaluated.

## CI and verification

.github/workflows/security.yml runs the bundled service, evaluates the PR base and uploads SARIF, the report and its SBOM. See [Action setup](action/README.md) and [dashboard intake](dashboard/README.md). Make the job a required merge check in your own repository. GitHub-hosted publishing and comments require a run in that repository.

```bash
python -m unittest discover -s tests -v
```

Tests use real scanners and a temporary Git repository. They cover a new call alongside a moved call, licence blocking in new-only mode, SPDX AND/OR, exact SBOM bytes, mismatched downloads, scanner failure and the v2 regression cases. Tests require network access to OSV and an available Trivy database. To rebuild fixtures/sample-image.tar.gz, run npm ci --ignore-scripts in sample-service and then python scripts/sample-image.py at the repo root. The image contains the locked dependency and sample files in a scratch layer. All scans are static.

Legacy policy version 1 explicitly selects the previous two-scanner profile. The included policy.json uses policy version 2 and emits report schema 3. The dashboard also accepts earlier schema 2 reports.
