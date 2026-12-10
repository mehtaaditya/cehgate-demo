# Cehgate v0.6.0

A security check for Node and Python changes. Cehgate runs Semgrep, Gitleaks, OSV-Scanner, Trivy configuration and image scans, and Syft. One policy decides PASS, FAIL or ERROR. The source inventory is CycloneDX JSON. The private dashboard tracks repository and PR history in SQLite when self-hosted.

## Install from the release

Use Linux x86-64 or Docker Desktop in Linux container mode on Windows x64. You need Docker with Compose v2, room for both unpacked images, and internet access for current scanner feeds. No Python or scanner installation is needed on the host for the commands below.

Download the release ZIP and SHA256SUMS together. On Windows use Get-FileHash to compare the ZIP's SHA256 against the sidecar. On Linux use sha256sum -c SHA256SUMS from the same directory. Extract the ZIP and open PowerShell or a terminal in the directory containing compose.yaml.

    docker load -i images/cehgate-images.tar.gz
    docker compose run --rm --no-deps dashboard set-password
    docker compose up -d --wait --no-build

Enter a password with at least twelve characters at the hidden prompt. Open http://localhost:8765 and sign in. An empty history is normal until the first upload or import. To build both images from source instead, use docker compose build dashboard and docker build --platform linux/amd64 --target cli -t cehgate-cli:0.6.0 .

## Configure

| File or setting | Purpose |
|---|---|
| policy.json | Threshold for each scanner, overrides by target branch, approver names, blocked licences, required SBOM and optional scanner failures. Default inspection fails closed. |
| policy/waivers.json | Empty trusted exception ledger supplied with the release. Each entry needs the repository, occurrence ID, reason, requester, allowed approver, approval time and expiry with timezone. Protect workflow and ledger changes with review. |
| dashboard/config.json | Listen address, SQLite path, session lifetime and secure-cookie setting. Compose binds the host port to loopback. Put shared installs behind HTTPS, preserve Host, and enable secure cookies. |
| CEHGATE_DASHBOARD_TOKEN | Per-repository upload credential. Issue via docker compose exec dashboard cehgate-dashboard --config /etc/cehgate/config.json issue-token OWNER/REPO and store the returned secret privately. |
| CEHGATE_DASHBOARD_URL | HTTPS address the runner can actually reach. Hosted runners cannot upload to your laptop's localhost. |
| CEHGATE_SITES_TOKEN | Only for an authorized private ChatGPT Sites deployment. Omit for the self-hosted dashboard. |

## Scan the bundled service

From PowerShell:

    New-Item -ItemType Directory -Force results | Out-Null
    docker run --rm -v "${PWD}:/work:ro" -v "${PWD}/results:/out" cehgate-cli:0.6.0 scan sample-service --branch main --repository example/sample --image-archive fixtures/sample-image.tar.gz --report /out/report.json
    $LASTEXITCODE

Linux equivalent:

    mkdir -p results
    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/work:ro" -v "$PWD/results:/out" cehgate-cli:0.6.0 scan sample-service --branch main --repository example/sample --image-archive fixtures/sample-image.tar.gz --report /out/report.json

Exit 0 is PASS. Exit 1 is a completed scan with a policy blocker. The deliberately vulnerable sample should give 1. Exit 2 is an incomplete inspection. Read scanner_runs, errors and warnings for the cause. The report's sbom.filename points to the original inventory relative to the report directory.

For a quick dashboard exercise with recorded data, import the supplied report and its exact inventory:

    docker compose run --rm -v "./examples:/examples:ro" dashboard import /examples/day2/report.json --sbom /examples/day2/e42256e7-3aeb-4072-b684-77f6ae8bf7e6/sbom.cdx.json

For your own scan use the results directory and its report-specific SBOM filename. The Action uploads automatically when a dashboard URL and token are configured. Interactive users can download the inventory from the matching history row. Direct report and download URLs require login.

## Install the GitHub Action

See .github/workflows/security.yml for the owned demo. In another owned repository copy the workflow into .github/workflows, check out the consumer project with full Git history, and check out the reviewed gate repository into trusted-gate: set repository to the gate's OWNER/REPO and ref to the full reviewed release commit recorded in SOURCE_COMMIT. For a private gate repository the consumer needs read access for that checkout. Use the corresponding reviewed ledger checkout for your consumer; keep it separate from PR-controlled application files. Replace sample-service and the image archive with the actual service and image. When running from a fork of this project, replace the demo dashboard destination and repository-specific secrets. Only supply upload credentials to trusted workflows.

For PRs use the exact base commit, a writable Git checkout and corresponding base image. A ZIP has no Git history. A full branch scan can be red even when a PR comparison was green. Select Cehgate security check as a required check in the target branch settings once it has run. Reusable action inputs and the code-scanning prerequisites are in action/README.md. SARIF is always included in the run artifact when the reporting step succeeds.

## Troubleshoot

| Symptom | Check and correction |
|---|---|
| Sample reports FAIL | Open blocking_fingerprints and occurrences in report.json. A planted blocker demonstrates the gate working. |
| ERROR or missing SBOM | Check scanner_runs and errors, image path, scanner feed access and write permission on results. Restore the dependency and rerun. |
| Dashboard returns 401 | Human reads require an active browser session. Machine uploads require an active repository token. Reset the password via set-password if necessary. |
| Upload returns 403 | Check the report repository matches the token scope and whether the destination is the self-hosted service or the private Site. |
| Dashboard is empty | Confirm import or delivery succeeded and select the correct repository and scan view. A CLI-only scan writes files locally. |
| Waiver exists but does not apply | Match repo and occurrence ID, trusted ledger revision, UTC time window and approver. Rerun after a waiver changes or expires. |
| Service is unhealthy | Inspect docker compose logs dashboard and /healthz. Confirm the database volume is mounted and accessible. |
| Clean-machine reproduction differs in count | Upstream vulnerability feeds change. Compare completion status, scope, policy and specific blocker identities. |

## Uninstall

1. Dashboard, retain data: run docker compose down in the install directory. The named volume retains passwords, sessions, repository keys, reports and SBOMs. Restart using docker compose up -d --wait.
2. Retire this repo's upload credentials before deleting the database. Use docker compose exec dashboard cehgate-dashboard --config /etc/cehgate/config.json list-tokens and then revoke-token TOKEN_ID using the same command prefix.
3. Complete dashboard removal: back up the database if needed. Only when its data may be erased, run docker compose down -v. This deletes this Compose project's named volume. Optionally remove cehgate-dashboard:0.6.0 and cehgate-cli:0.6.0 using docker image rm once no containers use them. Remove the extracted folder when its local reports are no longer needed.
4. GitHub Action: while changing the project's merge settings, remove **Cehgate security check** from the matching required status checks. Remove the caller workflow or just its Cehgate job if it also runs other checks. Remove the Cehgate repo secrets and variables used only by this integration. Revoke the matching dashboard upload token. If retiring the demonstration packaging workflows too, remove their callers. Open a disposable PR to verify that the gate is no longer scheduled or awaited. Existing GitHub run artifacts are governed by their retention policy.
5. The private ChatGPT Site is a separate installation. Removing Compose does not remove data already sent to that Site.

## Verify and review

TEST-DAY4.md contains hands-on checks. docs/day2-policy.md covers decision order. docs/day5-evidence.md records the four actual PR results. The release workflow installs the exact ZIP in a second fresh VM and produces the demo recording. The sample is for static inspection only. This release uses one shared dashboard password and a prebuilt inspection image; isolate viewers per client and build real service images for production workflows.
