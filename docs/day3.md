# Connect two repositories

## 1. Bring up the private dashboard

Install the package on your dashboard host with python -m pip install . in a virtual environment. Start cehgate-dashboard --db /path/to/gate.sqlite serve. Persist this database across restarts. Reads are intended for trusted administrators. The server listens on loopback. Use an authenticated private network or a TLS reverse proxy: restrict the UI, /api/runs GET and /sbom downloads to authorized staff. Allow authorized GitHub runners to reach POST /api/runs; the application enforces per-repository tokens there. A hosted GitHub runner cannot connect to localhost on your laptop. With Cloudflare Access or another upstream identity proxy, the runner also needs an allowed network path; the gate token authenticates only to Cehgate.

## 2. Register each repository

Run these commands on the dashboard host with GitHub CLI authenticated to the intended repository and permitted to set Actions secrets. Use the same database path as the server. This pipeline passes the token straight into GitHub's secret store.

```bash
set -o pipefail
repo=YOUR_ACCOUNT/YOUR_TEST_REPO
db=/path/to/gate.sqlite
cehgate-dashboard --db "$db" issue-token "$repo" | gh secret set CEHGATE_DASHBOARD_TOKEN --repo "$repo"
gh variable set CEHGATE_DASHBOARD_URL --repo "$repo" --body 'https://YOUR-DASHBOARD-HOST'
cehgate-dashboard --db "$db" list-tokens
```

Repeat with the second repository. list-tokens prints the token ID, repository, creation time and status. To rotate, issue a new token, save it to the corresponding repository, verify delivery, then run cehgate-dashboard --db "$db" revoke-token TOKEN_ID. A failure while setting a GitHub secret leaves a newly issued local credential; revoke its ID before retrying. The old global server environment token is no longer accepted.

## 3. Wire the workflow

Start with .github/workflows/security.yml in the dedicated demo repo. It scans sample-service and the checked-in image fixture. A push does a full scan. A PR compares the proposed checkout with the base SHA. The fixture deliberately fails a full scan. A second repository can call OWNER/GATE-REPO/action@FULL_REVIEWED_COMMIT_SHA after the gate is available to its runner. For a private gate repo, grant authorized consumer repos access in GitHub Actions settings. Supply the consumer's target and built image archive; for archives outside Git, provide the corresponding base archive on PRs.

Use one producer workflow and consistent scan target per repository and branch for comparable history. The dashboard uses the workflow's run number and attempt to order runs within a view. Its snapshots keep branch pushes, individual PRs, manual runs and historical local imports separate. Incomplete scans preserve the last completed findings. Avoid changes to the producer workflow identity without planning history migration.

The provided workflow takes its action and bundled policy from the trusted base on PRs. Protect the workflow, gate, policy and waiver ledger by review. Provide secrets only to trusted contributors and protected workflow definitions. Fork and Dependabot PRs skip token delivery and PR commenting. The job summary and permitted artifacts still provide feedback. Read access to the dashboard requires separate perimeter authentication.

## 4. Publish and enforce

Each eligible run saves report.json, SARIF, the original SBOM, and a short summary. The Action updates a single bot comment for eligible PRs and lists the first five blocking locations. GitHub code scanning must be enabled and the workflow must have security-events: write for the SARIF upload. If unavailable, set CEHGATE_UPLOAD_SARIF=false to retain SARIF as a downloadable artifact. Configure the Cehgate security check as required on the target branch after its first live run.

When CEHGATE_DASHBOARD_URL is set on an eligible event, missing credentials or failed delivery fail the job separately from the scan verdict. Transient delivery failures are retried with the identical payload; duplicate uploads do not create duplicate runs. An unconfigured URL leaves the Action usable without a dashboard.

## 5. Live demo checklist

1. Push a baseline to main and check its dashboard branch view.
2. Open a PR adding an MD5 call in a new named function; the main threshold blocks it. Confirm a red job, a SARIF result, and one bot comment.
3. Remove the added call. The PR job should pass absent other new or always-on blockers. Confirm the same comment updates and both attempts appear in the PR view. main still displays its own last push.
4. Merge only after review. The new main scan is a full scan and may still fail on the original planted issues.
5. Send a run from the second repository and verify it has a separate view. The local test suite exercises mismatched tokens, revocation, retries, and SBOM integrity.

Run the Day 3 checks locally:
```bash
python -m unittest discover -s tests -p test_day3.py
python -m unittest discover -s tests -p test_delivery.py
node tests/views.test.cjs
node tests/comment.test.cjs
```
