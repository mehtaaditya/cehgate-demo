"""Smoke test the Compose service in an isolated verification project."""
import base64
from hashlib import sha256
from http.cookiejar import CookieJar
import json
from pathlib import Path
import secrets
import subprocess
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPCookieProcessor, Request, urlopen

def compose(*args, **kwargs):
    return subprocess.run(["docker","compose",*args],check=True,capture_output=True,**kwargs)

def rejected(request, code):
    try:
        urlopen(request)
    except HTTPError as exc:
        assert exc.code == code, exc.code
    else:
        raise AssertionError("expected rejected request")

url="http://127.0.0.1:8765"
pw=secrets.token_urlsafe(32)
compose("run","--rm","-T","dashboard","set-password","--stdin",input=pw.encode())
compose("up","-d","--wait")
folder=Path("examples/day2")
report=json.loads((folder/"report.json").read_bytes())
sbom=(folder/report["sbom"]["filename"]).read_bytes()
token=compose("exec","-T","dashboard","cehgate-dashboard","--config","/etc/cehgate/config.json","issue-token",report["repository"]).stdout.decode().strip()
upload=Request(url+"/api/runs",data=json.dumps({"report":report,"sbom_b64":base64.b64encode(sbom).decode()}).encode())
rejected(upload,401)
upload.add_header("Authorization","Bearer "+token)
assert json.load(urlopen(upload))["run_id"]==report["run_id"]
compose("up","-d","--force-recreate","--wait")
assert json.load(urlopen(url+"/healthz"))["status"]=="ready"
path=url+"/sbom/"+report["run_id"]
rejected(path,401)
rejected(url+"/api/runs",401)
browser=build_opener(HTTPCookieProcessor(CookieJar()))
browser.open(url+"/login",data=urlencode({"password":pw}).encode()).close()
assert any(r["run_id"]==report["run_id"] for r in json.load(browser.open(url+"/api/runs")))
assert sha256(browser.open(path).read()).hexdigest()==report["sbom"]["sha256"]
print("Verified login, upload authorization, inventory integrity and persistence after container replacement.")
