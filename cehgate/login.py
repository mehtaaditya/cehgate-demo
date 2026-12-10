"""A single dashboard password and expiring, revocable browser sessions."""
import hashlib
import hmac
import secrets
import time
from http.cookies import CookieError, SimpleCookie

def initialize(db):
    db.execute("CREATE TABLE IF NOT EXISTS login (id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB, hash BLOB)")
    db.execute("CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, expires INTEGER NOT NULL)")

def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=64*1024**2)

def set_password(db, password):
    if not 12 <= len(password) <= 256:
        raise ValueError("Use a dashboard password of 12 to 256 characters")
    salt = secrets.token_bytes(16)
    digest = derive(password, salt)
    with db:
        db.execute("INSERT OR REPLACE INTO login VALUES (1,?,?)", (salt, digest))
        db.execute("DELETE FROM sessions")

def session(db, password, lifetime):
    # Serialize password rotation and issuance, including password verification.
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT salt, hash FROM login WHERE id=1").fetchone()
        if not row or not hmac.compare_digest(derive(password, row[0]), row[1]):
            return None
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
        db.execute("INSERT INTO sessions VALUES (?,?)", (digest_token(token), now+lifetime))
        return token

def digest_token(token):
    return hashlib.sha256(token.encode()).hexdigest()

def cookie_digest(header):
    cookie = SimpleCookie()
    try:
        cookie.load(header)
    except CookieError:
        return ""
    return digest_token(cookie["cehgate_session"].value) if "cehgate_session" in cookie else ""
