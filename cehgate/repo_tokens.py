"""Repository-bound write credentials for the dashboard."""
import hashlib
import re
import secrets
from datetime import datetime, timezone

REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def issue(db, repo):
    if not REPO.fullmatch(repo):
        raise ValueError("use owner/repository")
    key_id = secrets.token_hex(8)
    raw = f"cehg_{key_id}_{secrets.token_urlsafe(32)}"
    with db:
        db.execute("INSERT INTO tokens VALUES (?,?,?,?,NULL)", (
            key_id, repo.lower(), hashlib.sha256(raw.encode()).hexdigest(),
            datetime.now(timezone.utc).isoformat()))
    return raw


def owner(db, header):
    if not header.startswith("Bearer "):
        return None
    digest = hashlib.sha256(header[7:].encode()).hexdigest()
    row = db.execute("SELECT repo FROM tokens WHERE digest=? AND revoked IS NULL", (digest,)).fetchone()
    return row[0] if row else None


def revoke(db, key_id):
    with db:
        changed = db.execute("UPDATE tokens SET revoked=? WHERE id=? AND revoked IS NULL",
                             (datetime.now(timezone.utc).isoformat(), key_id)).rowcount
        if not changed:
            raise ValueError("active token ID not found")
