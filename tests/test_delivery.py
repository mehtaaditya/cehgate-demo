import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from functools import partial
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cehgate.dashboard import Handler, connect
from viewer import signed_in
from cehgate.repo_tokens import issue

ROOT = Path(__file__).resolve().parents[1]


class Delivery(unittest.TestCase):
    def test_report_intake_download_and_sarif(self):
        report = json.loads((ROOT / "examples/waived-v2.json").read_bytes())
        sbom = json.loads((ROOT / "examples/sample.cdx.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CEHGATE_DASHBOARD_TOKEN="test"):
            directory = Path(tmp)
            with connect(directory/"db") as db:
                token=issue(db,report["repository"])
            with ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, database=directory/"db")) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                base = f"http://127.0.0.1:{server.server_port}"
                browser = signed_in(base, directory/"db")
                payload = json.dumps({"report": report, "sbom": sbom}).encode()
                req = Request(base + "/api/runs", data=payload)
                try:
                    with self.assertRaises(HTTPError) as error:
                        urlopen(req)
                    self.assertEqual(error.exception.code,401)
                    req.add_header("Authorization","Bearer "+token)
                    for _ in range(2):
                        self.assertEqual(json.load(urlopen(req))["run_id"], report["run_id"])
                    self.assertEqual(len(json.load(browser.open(base+"/api/runs"))),1)
                    self.assertEqual(json.load(browser.open(base+"/sbom/"+report["run_id"])),sbom)
                    self.assertIn(b"Repository overview",browser.open(base).read())
                finally:
                    server.shutdown()
                    thread.join()
            (directory/"report.json").write_text(json.dumps(report))
            subprocess.run([sys.executable, ROOT/"action/publish.py", directory],check=True)
            results = json.loads((directory/"results.sarif").read_bytes())["runs"][0]["results"]
            self.assertEqual(len(results),2)
            self.assertEqual(sum("suppressions" in r for r in results),1)
            self.assertIn("| 2 | 2 | 1 | 1 |",(directory/"summary.md").read_text())
