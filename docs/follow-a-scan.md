# Follow a change through Cehgate

1. Open a pull request against main. GitHub starts the **Cehgate security check** automatically.
2. The runner scans the sample code, dependency list, configuration and image. On a pull request it also scans the exact commit the change is based on, so moving an existing issue does not automatically create a new one.
3. The policy decides whether the change passes. PASS means the configured checks completed and nothing applicable blocked. FAIL means a rule blocked the change. ERROR means the inspection was incomplete. A current approved waiver can exempt its matching occurrence until expiry.
4. Read the Cehgate comment on the pull request. Push a correction to the same branch and the same comment updates. Open the Actions job summary for delivery and scanner status.
5. In the Actions run, download the artifact. report.json records the decision. results.sarif contains findings in a format security tools can read. sbom.cdx.json lists the packages in the scanned source directory.
6. Open the private [dashboard](https://cehgate-security-aditya.sociablespark8.chatgpt.site), sign in with ChatGPT, and choose the repository and PR. Refresh after each run. The dashboard shows outstanding findings, severity, waiver expiry and run history. Download the package list from the corresponding history row.

The demo deliberately contains existing issues. A main-branch push evaluates all findings. A PR compares its changes with main. The same code can therefore produce a red main scan and a green PR when the PR introduces nothing that blocks.

The private Site verifies a signature on the exact report and inventory sent by the runner. A changed report fails verification. The workflow checks out the gate and policy at a reviewed commit. When changing the gate or policy, update the pinned commit in the workflow after review.

GitHub keeps two encrypted secrets. CEHGATE_SITES_TOKEN lets the runner reach the private Site. CEHGATE_DASHBOARD_TOKEN allows uploading reports for this repository. Code scanning upload is opt-in using the repository variable CEHGATE_UPLOAD_SARIF=true when GitHub Code Security is available. The artifact contains SARIF either way.

In this repository, branch protection on main requires **Cehgate security check** and disallows bypassing that requirement.
