"""Send the existing payload with bounded retries and verify the dashboard receipt."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def main():
    base = os.environ["URL"].rstrip("/")
    url = urlsplit(base)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError("dashboard URL must be an HTTPS origin or path")
    token = os.environ.get("TOKEN")
    if not token:
        raise ValueError("configured dashboard has no upload token")
    body = subprocess.check_output([sys.executable,"-I",str(Path(__file__).with_name("payload.py")),sys.argv[1]])
    run_id = json.loads(body)["report"]["run_id"]
    headers = {"Content-Type": "application/json"}
    sites_token = os.environ.get("SITES_TOKEN")
    if sites_token:
        signature = hmac.new(token.encode(), body, hashlib.sha256).hexdigest()
        body = json.dumps({"payload": base64.b64encode(body).decode(), "signature": signature}).encode()
        headers["OAI-Sites-Authorization"] = "Bearer " + sites_token
    else:
        headers["Authorization"] = "Bearer " + token
    request = Request(base+"/api/runs",data=body,headers=headers)
    print(json.dumps({"event":"delivery_started","run_id":run_id}), file=sys.stderr)
    opener = build_opener(NoRedirect)
    for attempt in range(3):
        try:
            with opener.open(request,timeout=30) as response:
                if json.load(response).get("run_id") != run_id:
                    raise ValueError("incorrect dashboard receipt")
            print(json.dumps({"event":"delivery_finished","run_id":run_id,"status":"ok"}), file=sys.stderr)
            return
        except HTTPError as exc:
            if exc.code not in (429,500,502,503,504) or attempt==2:
                raise ValueError(f"dashboard returned HTTP {exc.code}") from None
        except (TimeoutError,URLError):
            if attempt==2:
                raise ValueError("dashboard unreachable") from None
        time.sleep(2**attempt)


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        sys.exit(json.dumps({"event":"delivery_failed","diagnostic":str(exc)}))
