"""SQLite-backed report intake and local dashboard."""
import argparse
import base64
import hashlib
from datetime import datetime, timezone
from functools import partial
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit
from uuid import UUID

from .waivers import utc
from . import repo_tokens


def connect(path):
    db = sqlite3.connect(path, timeout=15)
    db.execute("CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, at TEXT, report TEXT, sbom TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, repo TEXT NOT NULL, digest TEXT UNIQUE NOT NULL, issued TEXT NOT NULL, revoked TEXT)")
    return db


def store(db, report, sbom=None):
    if not isinstance(report, dict) or report.get("schema_version") not in (2,3):
        raise ValueError("expected a v2 or v3 report")
    uid = str(UUID(report["run_id"]))
    at = utc(report["scanned_at"]).isoformat()
    if report["verdict"] not in {"FAIL", "PASS", "ERROR"}:
        raise ValueError("unknown verdict")
    for field in ("repository", "branch"):
        if not isinstance(report[field], str) or not report[field].strip():
            raise ValueError("missing run scope")
    for field in ("findings", "waivers", "errors"):
        if not isinstance(report[field], list):
            raise ValueError("invalid report arrays")
    ci = report.get("ci")
    if ci is not None:
        if ci["event"] not in ("push","pull_request","workflow_dispatch"):
            raise ValueError("unknown CI event")
        for key in ("run_id","number","attempt"):
            if type(ci[key]) != int or not 0 < ci[key] < 2**53:
                raise ValueError("invalid CI run identity")
        for key in ("source_branch","commit"):
            if not isinstance(ci[key],str) or not ci[key]:
                raise ValueError("invalid CI revision")
        if ci["event"]=="pull_request" and (type(ci["pr"]) != int or ci["pr"]<=0):
            raise ValueError("invalid PR number")
    for f in report["findings"]:
        if f["severity"] not in ("critical","high","medium","low","info") or not f["occurrences"]:
            raise ValueError("invalid finding")
        for key in ("path", "rule_id", "scanner"):
            if not isinstance(f[key], str):
                raise ValueError("invalid finding identity")
        for o in f["occurrences"]:
            if type(o["line"]) is not int or type(o["waived"]) is not bool or type(o["blocking"]) is not bool:
                raise ValueError("invalid occurrence")
    for w in report["waivers"]:
        utc(w["expires_at"])
        if not all(isinstance(w[k], str) for k in ("status","reason","approver","occurrence_id")):
            raise ValueError("invalid waiver")
    attachment = None
    if report["schema_version"] == 3:
        ref = report.get("sbom")
        if (ref is None) != (sbom is None):
            raise ValueError("report and SBOM must arrive together")
        if ref is not None:
            if not isinstance(sbom, bytes) or hashlib.sha256(sbom).hexdigest() != ref["sha256"]:
                raise ValueError("SBOM digest mismatch")
            if json.loads(sbom)["bomFormat"] != "CycloneDX":
                raise ValueError("expected CycloneDX")
            attachment = sbom
    elif sbom is not None:
        if isinstance(sbom, bytes):
            sbom = json.loads(sbom)
        if not isinstance(sbom,dict) or not (sbom.get("bomFormat")=="CycloneDX" or str(sbom.get("spdxVersion","")).startswith("SPDX-")):
            raise ValueError("invalid legacy inventory")
        attachment = json.dumps(sbom,sort_keys=True)
    payload = json.dumps(report, sort_keys=True)
    with db:
        db.execute("INSERT OR IGNORE INTO runs VALUES (?,?,?,?)", (uid,at,payload,attachment))
        old = db.execute("SELECT report,sbom FROM runs WHERE id=?", (uid,)).fetchone()
        if old != (payload,attachment):
            raise ValueError("conflicting data for existing run")
    return uid


class Handler(BaseHTTPRequestHandler):
    def __init__(self, *args, database, **kwargs):
        self.database = database
        super().__init__(*args, **kwargs)

    def send(self, status, data, mime="application/json", download=False):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if download:
            self.send_header("Content-Disposition", 'attachment; filename="sbom.json"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/views.js":
            return self.send(200,Path(__file__).with_name("views.js").read_bytes(),"text/javascript; charset=utf-8")
        if path == "/":
            return self.send(200, Path(__file__).with_name("dashboard.html").read_bytes(), "text/html; charset=utf-8")
        with connect(self.database) as db:
            if path == "/api/runs":
                query = "SELECT report,sbom IS NOT NULL FROM runs ORDER BY at DESC,id DESC"
                runs = [dict(json.loads(body), has_sbom=bool(has)) for body,has in db.execute(query)]
                return self.send(200, json.dumps(runs).encode())
            if path.startswith("/sbom/"):
                item = db.execute("SELECT sbom FROM runs WHERE id=?", (path[6:],)).fetchone()
                if item and item[0]:
                    return self.send(200,item[0] if isinstance(item[0],bytes) else item[0].encode(),download=True)
        self.send(404,b'{"error":"not found"}')

    def do_POST(self):
        if self.path != "/api/runs":
            return self.send(404,b'{}')
        auth = self.headers.get("Authorization", "")
        with connect(self.database) as db:
            if not repo_tokens.owner(db, auth):
                return self.send(401,b'{"error":"invalid upload token"}')
        try:
            size = int(self.headers.get("Content-Length","0"))
            if not 0 < size <= 16 * 1024 * 1024:
                return self.send(413,b'{}')
            req = json.loads(self.rfile.read(size))
            with connect(self.database) as db:
                db.execute("BEGIN IMMEDIATE")
                repo = repo_tokens.owner(db, auth)
                if repo is None:
                    return self.send(401,b'{"error":"inactive token"}')
                if req["report"]["repository"].lower() != repo:
                    return self.send(403,b'{"error":"token repository mismatch"}')
                attachment = base64.b64decode(req["sbom_b64"],validate=True) if "sbom_b64" in req else req.get("sbom")
                uid = store(db, req["report"], attachment)
            self.send(200,json.dumps({"run_id":uid}).encode())
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
            self.send(400,b'{"error":"invalid report, SBOM or conflicting run"}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db",type=Path,default=Path("cehgate.sqlite"))
    sub = parser.add_subparsers(dest="command",required=True)
    load = sub.add_parser("import")
    load.add_argument("report",type=Path)
    load.add_argument("--sbom",type=Path)
    serve = sub.add_parser("serve")
    serve.add_argument("--port",type=int,default=8765)
    issue = sub.add_parser("issue-token")
    issue.add_argument("repository")
    revoke = sub.add_parser("revoke-token")
    revoke.add_argument("token_id")
    sub.add_parser("list-tokens")
    args = parser.parse_args()
    if args.command in {"issue-token","revoke-token","list-tokens"}:
        with connect(args.db) as db:
            if args.command == "issue-token":
                print(repo_tokens.issue(db,args.repository))
            elif args.command == "revoke-token":
                repo_tokens.revoke(db,args.token_id)
            else:
                for record in db.execute("SELECT id,repo,issued,COALESCE(revoked,'active') FROM tokens ORDER BY repo,issued"):
                    print(*record)
        return
    if args.command == "import":
        with connect(args.db) as db:
            print(store(db,json.loads(args.report.read_bytes()),args.sbom.read_bytes() if args.sbom else None))
        return
    with ThreadingHTTPServer(("127.0.0.1",args.port),partial(Handler,database=args.db)) as server:
        print(f"Dashboard on http://127.0.0.1:{args.port}",flush=True)
        server.serve_forever()
