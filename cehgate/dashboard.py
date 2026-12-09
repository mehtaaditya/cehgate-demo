"""SQLite-backed report intake and local dashboard."""
import argparse
import base64
import hashlib
from datetime import datetime, timezone
from functools import partial
import getpass
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from .waivers import utc
from . import repo_tokens, login
from .events import emit


def connect(path):
    db = sqlite3.connect(path, timeout=15)
    db.execute("CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, at TEXT, report TEXT, sbom TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, repo TEXT NOT NULL, digest TEXT UNIQUE NOT NULL, issued TEXT NOT NULL, revoked TEXT)")
    login.initialize(db)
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
    def __init__(self, *args, database, session_seconds=3600, secure_cookie=False, **kwargs):
        self.session_seconds = session_seconds
        self.secure_cookie = secure_cookie
        self.database = database
        super().__init__(*args, **kwargs)

    def log_request(self, code="-", size="-"):
        emit("dashboard_request", method=self.command, status=code)

    def send(self, status, data, mime="application/json", download=False, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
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
        if path == "/healthz":
            try:
                with sqlite3.connect(Path(self.database).resolve().as_uri()+"?mode=rw", uri=True, timeout=2) as db:
                    db.execute("SELECT id FROM runs LIMIT 1").fetchone()
            except sqlite3.Error:
                return self.send(503, b'{"status":"unavailable"}')
            return self.send(200, b'{"status":"ready"}')
        if path == "/login":
            return self.send(200, Path(__file__).with_name("login.html").read_bytes(), "text/html; charset=utf-8")
        digest = login.cookie_digest(self.headers.get("Cookie", ""))
        with connect(self.database) as db:
            active = db.execute("SELECT 1 FROM sessions WHERE digest=? AND expires>?", (digest, time.time())).fetchone()
        if not active:
            if path == "/":
                return self.send(303, b"", headers=[("Location","/login")])
            return self.send(401, b'{"error":"sign in required"}')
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
        if self.path in ("/login", "/logout"):
            origin = self.headers.get("Origin")
            scheme = "https" if self.secure_cookie else "http"
            if origin and origin != scheme + "://" + self.headers.get("Host",""):
                return self.send(403, b"{}")
            flags = "; Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if self.secure_cookie else "")
            with connect(self.database) as db:
                if self.path == "/logout":
                    db.execute("DELETE FROM sessions WHERE digest=?", (login.cookie_digest(self.headers.get("Cookie","")),))
                    token, age, location = "", 0, "/login"
                else:
                    try:
                        size = int(self.headers.get("Content-Length","0"))
                        if not 0 < size <= 4096:
                            raise ValueError
                        password = parse_qs(self.rfile.read(size).decode(),max_num_fields=1)["password"][0]
                        if len(password)>256:
                            raise ValueError
                    except (ValueError, KeyError, UnicodeError):
                        return self.send(400,b"{}")
                    token = login.session(db,password,self.session_seconds)
                    if not token:
                        return self.send(401,b'Incorrect password. <a href="/login">Try again</a>',"text/html")
                    age, location = self.session_seconds, "/"
            headers = [("Location",location),("Set-Cookie",f"cehgate_session={token}; Max-Age={age}{flags}")]
            return self.send(303,b"",headers=headers)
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
    parser.add_argument("--config", type=Path)
    parser.add_argument("--db",type=Path)
    sub = parser.add_subparsers(dest="command",required=True)
    load = sub.add_parser("import")
    load.add_argument("report",type=Path)
    load.add_argument("--sbom",type=Path)
    serve = sub.add_parser("serve")
    serve.add_argument("--port",type=int)
    setup = sub.add_parser("set-password")
    setup.add_argument("--stdin", action="store_true", help="read password from a pipe")
    issue = sub.add_parser("issue-token")
    issue.add_argument("repository")
    revoke = sub.add_parser("revoke-token")
    revoke.add_argument("token_id")
    sub.add_parser("list-tokens")
    args = parser.parse_args()
    settings = dict(database="cehgate.sqlite", host="127.0.0.1", port=8765, session_seconds=3600, secure_cookie=False)
    if args.config:
        data = json.loads(args.config.read_bytes())
        if not isinstance(data,dict) or data.keys()-settings.keys():
            parser.error("invalid dashboard config keys")
        settings.update(data)
    if (type(settings["session_seconds"]) is not int or not 60 <= settings["session_seconds"] <= 86400
        or type(settings["port"]) is not int or not 1 <= settings["port"] <= 65535
        or type(settings["secure_cookie"]) is not bool or not isinstance(settings["host"],str)
        or not isinstance(settings["database"],str)):
        parser.error("invalid dashboard settings")
    args.db = args.db or Path(settings["database"])
    if args.command == "set-password":
        password = sys.stdin.readline().rstrip("\r\n") if args.stdin else getpass.getpass("Dashboard password: ")
        if not args.stdin and password != getpass.getpass("Confirm password: "):
            parser.error("passwords differ")
        with connect(args.db) as db:
            login.set_password(db,password)
        return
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
    with connect(args.db) as db:
        if not db.execute("SELECT 1 FROM login").fetchone():
            parser.error("run set-password before starting the dashboard")
    handler = partial(Handler,database=args.db,session_seconds=settings["session_seconds"],secure_cookie=settings["secure_cookie"])
    with ThreadingHTTPServer((settings["host"],args.port or settings["port"]),handler) as server:
        emit("dashboard_listening", port=server.server_port)
        server.serve_forever()
