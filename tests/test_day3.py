import copy
from functools import partial
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from cehgate.dashboard import connect, Handler
from viewer import signed_in
from cehgate.repo_tokens import issue, revoke

ROOT = Path(__file__).resolve().parents[1]


class DayThree(unittest.TestCase):
    def test_two_repository_delivery(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            dbpath = directory / "db"
            with connect(dbpath) as db:
                a = issue(db,"test/a")
                b = issue(db,"test/b")
                replacement = issue(db,"test/a")
                self.assertNotIn(a, str(db.execute("select * from tokens").fetchall()))
            with ThreadingHTTPServer(("127.0.0.1",0),partial(Handler,database=dbpath)) as server:
                worker = threading.Thread(target=server.serve_forever,daemon=True)
                worker.start()
                base = f"http://127.0.0.1:{server.server_port}"
                browser = signed_in(base, dbpath)
                def send(body, token):
                    req = Request(base+"/api/runs",data=json.dumps(body).encode(),
                                  headers={"Authorization":"Bearer "+token})
                    try:
                        with urlopen(req) as result: return result.status
                    except HTTPError as exc: return exc.code
                try:
                    shutil.copytree(ROOT/"examples/day2", directory/"run")
                    f = directory/"run/report.json"
                    r = json.loads(f.read_bytes())
                    r.update(repository="test/a",run_id=str(uuid4()))
                    f.write_text(json.dumps(r))
                    event=directory/"event.json"
                    event.write_text(json.dumps({"number":17,"pull_request":{"head":{"sha":"a"*40},"base":{"sha":"b"*40}}}))
                    env=dict(os.environ,GITHUB_ACTIONS="true",GITHUB_EVENT_NAME="pull_request",
                        GITHUB_EVENT_PATH=str(event),GITHUB_RUN_ID="100",GITHUB_RUN_NUMBER="7",
                        GITHUB_RUN_ATTEMPT="1",GITHUB_HEAD_REF="feature/demo",GITHUB_SHA="c"*40)
                    subprocess.run([sys.executable,ROOT/"action/publish.py",f.parent],env=env,check=True)
                    body=json.loads(subprocess.check_output([sys.executable,ROOT/"action/payload.py",f.parent]))
                    self.assertEqual(body["report"]["ci"]["pr"],17)
                    summary=(f.parent/"summary.md").read_text()
                    self.assertIn("Blocking findings",summary)
                    self.assertIn("https://github.com/test/a/actions/runs/100",summary)
                    self.assertEqual(send(body,a),200)
                    self.assertEqual(send(body,a),200)
                    other=copy.deepcopy(body)
                    other["report"].update(repository="test/b",run_id=str(uuid4()))
                    self.assertEqual(send(other,a),403)
                    self.assertEqual(send(other,b),200)
                    with connect(dbpath) as db: revoke(db,a.split("_")[1])
                    self.assertEqual(send(body,a),401)
                    self.assertEqual(send(body,replacement),200)
                    self.assertEqual(send(other,b),200)
                    runs=json.load(browser.open(base+"/api/runs"))
                    self.assertEqual(len(runs),2)
                    import hashlib
                    self.assertEqual(hashlib.sha256(browser.open(base+"/sbom/"+r["run_id"]).read()).hexdigest(),r["sbom"]["sha256"])
                finally:
                    server.shutdown()
                    worker.join()
