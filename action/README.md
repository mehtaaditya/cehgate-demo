# GitHub Action

Use action/action.yml with an Ubuntu x64 runner and Python 3.10+. The bundled .github/workflows/security.yml runs the sample automatically. Import this project into your own repo on its base branch first. The demo has two intentional blockers, so its job should fail with a report artifact. The existing ZIP is source only and does not publish the action to GitHub.

For another repository, use OWNER/PROJECT/action@REVIEWED_FULL_COMMIT_SHA after publishing. Checkout that application's code before invoking the action. Set target to its service directory. Retain the permissions from the example workflow. Protect the workflow, trusted policy, ledger, scanner ignore configuration and gate source from unreviewed changes. Never execute a PR's service or install the gate package from an untrusted PR. The example loads the implementation from the target branch commit on pull requests. Select this job as a required status check in branch protection.

The action installs the CLI, runs both scanners, publishes the CLI-generated CycloneDX SBOM, writes the step summary, uploads SARIF and retains report.json, results.sarif, the run-specific sbom.cdx.json and summary.md as an artifact. It updates its own comment on eligible same-repo PRs and preserves the exit status. Fork and Dependabot PRs receive the job summary; PR commenting is skipped there. SARIF publishing requires GitHub code scanning on the repo. If unavailable, set the CEHGATE_UPLOAD_SARIF repository variable to false. SARIF remains in the artifact. Keep each scan job name unique for artifact naming.

To enable waivers set the waivers input to the path of a trusted, reviewed ledger. In the example workflow use trusted-gate/path/to/ledger.json. The repository field must match github.repository. To change approvers or thresholds, pass a trusted policy file as the policy input.

To deliver results, supply dashboard-url (HTTPS origin) and dashboard-token (secret) only on trusted workflow events. The endpoint must be reachable from the runner. Do not provide tokens to untrusted jobs. A self-hosted runner behind your private ingress is one option. Required upload or delivery failures fail the workflow job independently of the output verdict.

Day 2 requires image-archive. For PRs set base to the exact base SHA and fetch sufficient Git history. For archives built outside the checkout, pass base-image-archive as well. Use images built from the corresponding checked-out revision. The default workflow uses the bundled archive on each revision.
