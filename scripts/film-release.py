"""A live, captioned acceptance session for a disposable Linux VM."""
import base64
import hashlib
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen, build_opener, HTTPCookieProcessor
import zipfile

from playwright.sync_api import sync_playwright

archive, receipt = [Path(s).resolve() for s in sys.argv[1:]]
receipt.mkdir(exist_ok=True,parents=True)
os.chdir(tempfile.mkdtemp(prefix="cehgate-demo-"))
os.environ["COMPOSE_PROJECT_NAME"]="cehgateaccept"
url="http://127.0.0.1:8765"
password=secrets.token_urlsafe(32)
start=time.monotonic()
chapters=[]

def say(line=""):
    print(line,flush=True)

def chapter(title,voice):
    chapters.append(dict(offset=round(time.monotonic()-start,2),title=title,voice=voice))
    say("\033[2J\033[H\033[1;36mCEHGATE      /      RELEASE ACCEPTANCE                             0.6.0\033[0m")
    say("─"*72)
    say("\033[1;33m"+title+"\033[0m\n")

def hold(seconds):
    time.sleep(max(0,seconds-(time.monotonic()-start-chapters[-1]["offset"])))

def run(*argv,data=None,expected=0):
    p=subprocess.run(argv,input=data,capture_output=True)
    if p.returncode!=expected:
        raise RuntimeError(f"{argv[0]} exited {p.returncode}, expected {expected}: "+p.stderr.decode(errors="replace")[-1600:])
    return p.stdout

def compose(*args,**kw):
    return run("docker","compose",*args,**kw)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def ingest(folder):
    r=json.loads((folder/"report.json").read_bytes())
    raw=(folder/r["sbom"]["filename"]).read_bytes()
    assert digest(raw)==r["sbom"]["sha256"]
    token=compose("exec","-T","dashboard","cehgate-dashboard","--config","/etc/cehgate/config.json","issue-token",r["repository"]).decode().strip()
    data=json.dumps({"report":r,"sbom_b64":base64.b64encode(raw).decode()}).encode()
    with urlopen(Request(url+"/api/runs",data=data,headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})) as resp:
        assert json.load(resp)["run_id"]==r["run_id"]
    return r

def show(r):
    ci=r["ci"]
    say(f"GitHub PR #{ci['pr']}   |   run {ci['number']}   |   attempt {ci['attempt']}")
    say("UTC           "+r["scanned_at"])
    say("Workflow ID   "+str(ci["run_id"]))
    say("Verdict       "+r["verdict"])
    blocks=[(f,o) for f in r["findings"] for o in f["occurrences"] if o["blocking"]]
    say("Blockers      "+str(len(blocks)))
    if blocks:
        f,o=blocks[0];say(f"Rule          {f['rule_id']}\nLocation      {f['path']}:{o['line']}")
    for w in r["waivers"]:
        say("Waiver        "+w["status"]+"\nExpiry UTC    "+w["expires_at"])

chapter("01   Install the delivered ZIP on a fresh VM",
"This is a real installation on a fresh Ubuntu runner. The build ran on a different machine. Here we have only the delivered archive and checksum. First we verify the bytes. Then we load both Docker images. The larger image carries the scanners. The dashboard only needs the tools for storing and reading reports.")
with archive.open("rb") as f: got=hashlib.file_digest(f,"sha256").hexdigest()
assert got==(archive.parent/"SHA256SUMS").read_text().split()[0]
say("$ sha256sum -c SHA256SUMS\n  "+archive.name+"    OK\n  "+got)
with zipfile.ZipFile(archive) as z:z.extractall()
os.chdir("cehgate-0.6.0")
say("\nSource commit  "+Path("SOURCE_COMMIT").read_text().strip())
say("\n$ docker load -i images/cehgate-images.tar.gz")
say(run("docker","load","-i","images/cehgate-images.tar.gz").decode().strip())
hold(36)

chapter("02   Start the private dashboard",
"A single password gives a person access to the self-hosted dashboard. There is no user registration. The password is entered privately for this demonstration. A health check confirms the database is available. The report endpoint must still reject a browser without a valid session.")
say("$ docker compose run --rm dashboard set-password")
compose("run","--rm","-T","--no-deps","dashboard","set-password","--stdin",data=password.encode())
say("  Password initialized with hidden input.\n\n$ docker compose up -d --wait --no-build")
compose("up","-d","--wait","--no-build")
say("  GET /healthz    "+str(urlopen(url+"/healthz").status))
try:urlopen(url+"/api/runs")
except HTTPError as e:assert e.code==401
else:raise RuntimeError("anonymous access unexpectedly succeeded")
say("  GET /api/runs   401   sign-in required")
hold(37)

chapter("03   Run the scanners on the bundled service",
"The program now scans a real Node service and its image. Semgrep checks the source, Gitleaks looks for credentials, OSV checks dependencies, and Trivy inspects configuration and image packages. Syft produces the software inventory. For this intentionally vulnerable sample, exit one means the inspection worked and found something that blocks.")
say("$ cehgate scan sample-service --branch main\n    --repository example/sample\n    --image-archive fixtures/sample-image.tar.gz\n\nInspecting source, dependencies, secrets, configuration and image…")
out=Path("results").resolve();out.mkdir()
run("docker","run","--rm","--user",f"{os.getuid()}:{os.getgid()}","-e","HOME=/tmp","-v",f"{Path.cwd()}:/work:ro","-v",f"{out}:/out","cehgate-cli:0.6.0","scan","sample-service","--branch","main","--repository","example/sample","--image-archive","fixtures/sample-image.tar.gz","--report","/out/report.json",expected=1)
r=ingest(out)
assert r["verdict"]=="FAIL" and not r["errors"]
for name,tool in r["scanner_runs"].items():say("  "+name.ljust(16)+tool["status"])
say(f"\n  FAIL    {len(r['blocking_fingerprints'])} blocking groups")
say("  Report delivered to this dashboard.")
time.sleep(5);hold(43)

chapter("04   Why GitHub blocked the pull request",
"The next four reports are original GitHub artifacts from pull request three. They are included with the release and imported here for review. One extra weak hash call crossed the threshold. The report gives its rule, file and line. The application already had other issues; this particular change introduced the blocker.")
reports={p.name:ingest(p) for p in sorted(Path("evidence/day5").iterdir()) if p.is_dir()}
show(reports["1-blocked"]);hold(34)

chapter("05   Same application, temporary waiver, real expiry",
"The application was unchanged when the reviewed fixture exception became active. Only one occurrence could be waived. This was a solo test of configured approval roles. Later the real expiry passed and a new run evaluated the same code again. The old green decision remains in history. The new decision is red.")
show(reports["2-waived"]);say("\n"+"─"*65+"\n");show(reports["3-expired"]);hold(45)

chapter("06   Fix the code and rerun",
"The final revision removed the additional weak hash call. The pull request passed. The old waiver was expired and did not excuse anything. A full branch scan can still show existing issues. The change passed because it introduced no remaining blocker under the pull request policy.")
show(reports["4-fixed"]);say("\nThe fresh dashboard now holds the full scan and all four PR records.")
hold(34)

chapter("07   Review the history and download its SBOM",
"The browser opens the actual self-hosted dashboard. We sign in, choose the demo repository, and inspect its pull request. The four rows belong to real runs. The download link in each row retrieves that scan's software inventory. We will compare the downloaded bytes with the digest in the report.")
with sync_playwright() as api:
    browser=api.chromium.launch(executable_path=shutil.which("google-chrome") or shutil.which("chromium"),headless=False,args=["--no-sandbox","--window-position=0,0","--window-size=1280,720"])
    ctx=browser.new_context(viewport={"width":1230,"height":580},accept_downloads=True)
    page=ctx.new_page();page.goto(url);time.sleep(4)
    page.locator('input[name=password]').fill(password);page.get_by_role("button",name="Sign in").click()
    page.locator("#repo").select_option("mehtaaditya/cehgate-demo");time.sleep(7)
    page.locator("#waivers").scroll_into_view_if_needed();time.sleep(7)
    page.locator("#history").scroll_into_view_if_needed();time.sleep(5)
    with page.expect_download() as download:page.locator("#history").get_by_role("link",name="Download").first.click()
    assert digest(download.value.path().read_bytes())==reports["4-fixed"]["sbom"]["sha256"]
    page.screenshot(path=str(receipt/"dashboard.png"))
    hold(48);browser.close()

chapter("08   Retain the history, then remove the test installation",
"An ordinary Compose shutdown preserves the database. After starting it again we sign in and verify the same five reports and the exact inventory. Permanent removal also deletes the data volume. This purge runs only on this disposable test machine. To retire the GitHub action, remove the branch requirement, remove its workflow and revoke its upload key.")
say("$ docker compose down\n$ docker compose up -d --wait --no-build")
compose("down");compose("up","-d","--wait","--no-build")
viewer=build_opener(HTTPCookieProcessor(CookieJar()))
viewer.open(url+"/login",data=urlencode({"password":password}).encode()).close()
assert len(json.load(viewer.open(url+"/api/runs")))==5
fixed=reports["4-fixed"]
assert digest(viewer.open(url+"/sbom/"+fixed["run_id"]).read())==fixed["sbom"]["sha256"]
say("  Five reports survived. SBOM download verified.\n\n$ docker compose down -v   # disposable VM only")
compose("down","-v")
assert not run("docker","volume","ls","-q","--filter","label=com.docker.compose.project=cehgateaccept").strip()
say("  Project volume removed.\n\nGitHub uninstall order\n  1. Retire required check\n  2. Remove workflow and unused secrets\n  3. Revoke the repo upload token\n\nRelease acceptance complete.")
hold(43)
(receipt/"chapters.json").write_text(json.dumps(chapters))
(receipt/"install-receipt.json").write_text(json.dumps(dict(revision=Path("SOURCE_COMMIT").read_text().strip(),sha256=got,verified_reports=5,full_scan_verdict=r["verdict"],login_download_persistence_and_purge="verified"),indent=2))
