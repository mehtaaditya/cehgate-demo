# Cehgate 0.6.0 • self-hosted test guide

Extract the ZIP. Open PowerShell in the folder containing compose.yaml. Start Docker Desktop in Linux-container mode. The bundled scanner binaries target linux/amd64. Initial builds and vulnerability lookups require internet access. For the first dashboard test you need only Docker Desktop with Compose.

## Optional prebuilt images

On a successful Day 4 packaging run, open GitHub Actions and download the private artifact cehgate-linux-amd64-images. Extract the artifact ZIP and run docker load -i cehgate-images.tar.gz. The archive contains both images. Skip both build commands below after loading the images. The artifact is retained for three days; the Dockerfile and source ZIP remain usable for later builds.

## Start and sign in

    docker compose build dashboard
    docker compose run --rm dashboard set-password
    docker compose up -d --wait

Enter a password of 12–256 characters at the hidden prompt. Visit http://localhost:8765 and sign in. There is one dashboard password and no account registration. On an existing installation, set-password resets it and invalidates outstanding browser sessions. Browser sessions also expire after one hour by default. The login is for reading reports. GitHub uploads still require a per-repository bearer token.

## See real example data right away

Run this as one command from the same folder:

    docker compose run --rm -v "./examples:/examples:ro" dashboard import /examples/day2/report.json --sbom /examples/day2/e42256e7-3aeb-4072-b684-77f6ae8bf7e6/sbom.cdx.json

Refresh the dashboard. Open the example/sample history and download its inventory. Click Sign out. Open http://localhost:8765/api/runs or http://localhost:8765/sbom/e42256e7-3aeb-4072-b684-77f6ae8bf7e6 directly. Both should give HTTP 401. Log in again to read them. Test persistence with the next command, then refresh:

    docker compose up -d --force-recreate --wait

Readiness: http://localhost:8765/healthz should show ready. This route only checks the dashboard database. For a graceful stop use docker compose down. Keep the named volume to retain your reports, upload keys and password.

## Run the scanners yourself from PowerShell

    docker build --platform linux/amd64 --target cli -t cehgate-cli:0.6.0 .
    New-Item -ItemType Directory -Force results | Out-Null
    docker run --rm --platform linux/amd64 -v "${PWD}:/work:ro" -v "${PWD}/results:/out" cehgate-cli:0.6.0 scan sample-service --repository example/sample --branch main --image-archive fixtures/sample-image.tar.gz --report /out/report.json
    $LASTEXITCODE

Expect exit 1 on the deliberately vulnerable sample. Exit 0 means PASS. Exit 2 means incomplete inspection. Exact counts can change with advisory feeds. Open results/report.json and read scanner_runs, warnings, errors and verdict. The sbom.filename field identifies the inventory under results/. This CLI produces the report and SBOM; the Action handles SARIF and PR comments.

For a new-only scan, use a Git clone with the base commit available. Mount a disposable writable clone at /work so Git can add and remove a temporary worktree. For example, inside WSL, from a Linux-owned clone:

    mkdir -p results
    BASE=$(git rev-parse HEAD)
    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/work" cehgate-cli:0.6.0 scan sample-service --repository example/sample --branch main --base "$BASE" --image-archive fixtures/sample-image.tar.gz --report results/report.json

## Test a scanner failure on purpose

Repeat the full PowerShell scan with --image-archive fixtures/missing.tar.gz and --report /out/required.json. Default policy yields ERROR, exit 2, and trivy-image has status error. To test a different policy in a disposable file:

    $policy = Get-Content policy.json -Raw | ConvertFrom-Json
    $policy | Add-Member -NotePropertyName optional_scanners -NotePropertyValue @('trivy-image') -Force
    [IO.File]::WriteAllText((Join-Path $PWD 'policy-test.json'), ($policy | ConvertTo-Json -Depth 10))

Repeat the missing-image scan with --policy policy-test.json and --report /out/optional.json. The scanner still shows error and a warning identifies missing coverage. The other planted findings can still make this FAIL. Required inventory, licences and baseline evidence retain their existing checks. The demo’s GitHub policy and your primary policy file are unaffected. The optional list applies to policy version 2.

## Configuration and uploads

dashboard/config.json controls host, port, SQLite file, session lifetime and the Secure cookie flag. The volume stores /data/cehgate.sqlite. The container listens internally on 0.0.0.0; Compose publishes only to the host's loopback interface. For a shared deployment, put an HTTPS reverse proxy in front, preserve the original Host header, and enable secure_cookie. If you change the port, keep the Compose port mapping and health check in sync. The hosted ChatGPT Site is a separate deployment.

To issue a machine upload credential:

    docker compose run --rm dashboard issue-token OWNER/REPO

Treat the output as a secret; store it in that repo’s Actions secret CEHGATE_DASHBOARD_TOKEN. Configure the Action's dashboard-url to your own runner-reachable HTTPS service and leave its sites-token input empty. A GitHub-hosted runner cannot reach localhost on your laptop. Repository uploads use POST /api/runs; the web login grants only read access. The dedicated demo workflow already has a hosted Site configured. A self-hosted consumer must set its own URL and token. Use list-tokens and revoke-token TOKEN_ID for administration.

## Verification and logs

docker compose logs dashboard shows JSON events. The current CLI emits scanner_finished events on stderr with the run ID, head/base scope, duration, status and error category. The report has the diagnostic text. Required failures stop approval by default.

On a clean Linux machine with Docker, Compose, Python 3 and Node, run bash scripts/verify-day4.sh. Stop other services using localhost:8765 first. It creates a separate disposable Compose project, checks anonymous access, upload authorization, session login, database persistence and exact SBOM bytes, builds the scanner image, runs the Python suite including full and base scans, and runs the JavaScript tests. Integration tests need access to scanner data services. The Day 4 packaging workflow runs this same script on GitHub.
