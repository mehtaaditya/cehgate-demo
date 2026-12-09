import copy
import json
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

from cehgate import adapters, cli, waivers
from cehgate.dashboard import Handler, connect
from viewer import signed_in

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT/"policy.json").read_text())

class Rules(unittest.TestCase):
    def test_normalisation_dedup_and_policy(self):
        config = {"SchemaVersion":2,"Results":[{"Target":"deployment.yaml","Misconfigurations":[{
            "Status":"FAIL","ID":"AVD-TEST","Severity":"HIGH","Title":"Privileged",
            "CauseMetadata":{"Resource":"pod.demo","StartLine":7}}]}]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(adapters,"invoke",return_value=config):
                rows,_ = adapters.trivy("trivy-iac",root,root,root/"raw",None,"demo","high")
            row = rows[0]
            self.assertEqual((row["severity"],row["path"],row["line"]),("high","deployment.yaml",7))
            other = dict(row,occurrence_id="other",line=20)
            with patch.object(cli.legacy,"scan",return_value=[]), patch.object(adapters,"osv",return_value=([],{})), patch.object(adapters,"trivy",side_effect=[([row,row,other],{}), OSError("missing image tool")]), patch.object(cli.inventory,"generate",return_value=([],None)):
                unique,runs,errors,_ = cli.inspect_tree(root,root,None,"demo",root/"head",POLICY)
            self.assertIn("trivy-image",errors)
            self.assertEqual(runs["trivy-image"]["status"],"error")
            self.assertEqual(len(unique),2)
            finding, = cli.decide(unique,[row],cli.policy_for(POLICY,"main"),[])
            self.assertEqual([(x["change"],x["blocking"]) for x in finding["occurrences"]],[("existing",False),("new",True)])

    def test_optional_failure_and_required_inventory(self):
        policy = dict(POLICY,optional_scanners=["osv"])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.object(cli.legacy,"scan",return_value=[]), patch.object(adapters,"osv",side_effect=TimeoutError()), patch.object(adapters,"trivy",side_effect=OSError("offline")), patch.object(cli.inventory,"generate",side_effect=ValueError("invalid SBOM")):
                _,runs,errors,_=cli.inspect_tree(root,root,None,"demo",root/"head",policy)
            self.assertEqual(runs["osv"]["status"],"error")
            self.assertNotIn("osv",errors)
            self.assertIn("syft",errors)
        with self.assertRaises(ValueError):
            cli.policy_for(dict(POLICY,optional_scanners=["syft"]),"main")

    def test_expiry_boundary(self):
        now=datetime(2030,1,1,tzinfo=timezone.utc)
        record={"approved_at":(now-timedelta(days=1)).isoformat(),"expires_at":now.isoformat(),"occurrence_id":"a"}
        row={"occurrence_id":"a"}
        for when,expected in [(now-timedelta(microseconds=1),True),(now,False)]:
            waivers.apply([row],[record],when)
            self.assertEqual(row["waived"],expected)

class Dashboard(unittest.TestCase):
    def test_login_health_expiry_and_logout(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"db"
            with connect(db): pass
            with ThreadingHTTPServer(("127.0.0.1",0),partial(Handler,database=db)) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True)
                thread.start()
                url=f"http://127.0.0.1:{server.server_port}"
                try:
                    self.assertIn(b'Dashboard password',urlopen(url).read())
                    for path in ("/api/runs","/sbom/anything"):
                        with self.assertRaises(HTTPError) as err: urlopen(url+path)
                        self.assertEqual(err.exception.code,401)
                    viewer=signed_in(url,db)
                    self.assertEqual(viewer.open(url+"/api/runs").read(),b"[]")
                    self.assertEqual(viewer.open(url+"/logout",data=b"").status,200)
                    with self.assertRaises(HTTPError): viewer.open(url+"/api/runs")
                    viewer=signed_in(url,db)
                    with connect(db) as conn: conn.execute("UPDATE sessions SET expires=0")
                    with self.assertRaises(HTTPError): viewer.open(url+"/api/runs")
                    self.assertEqual(urlopen(url+"/healthz").status,200)
                    with sqlite3.connect(db) as conn: conn.execute("DROP TABLE runs")
                    with self.assertRaises(HTTPError) as err: urlopen(url+"/healthz")
                    self.assertEqual(err.exception.code,503)
                finally:
                    server.shutdown()
                    thread.join()
