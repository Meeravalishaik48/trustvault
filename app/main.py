from __future__ import annotations

import hashlib
import hmac
import json
import logging
import mimetypes
import os
import secrets
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, URLSafeTimedSerializer

try:  # PostgreSQL is optional: without DATABASE_URL the app runs on local SQLite.
    import psycopg
    from psycopg.rows import dict_row
    from psycopg_pool import ConnectionPool
except ImportError:  # pragma: no cover
    psycopg = None

log = logging.getLogger("trustvault")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("TRUSTVAULT_DATA_DIR", BASE_DIR / "data"))
STORAGE_DIR = Path(os.getenv("TRUSTVAULT_STORAGE_DIR", BASE_DIR / "storage"))
DB_PATH = DATA_DIR / "trustvault.sqlite3"
# Persistent mode (e.g. Render free + Supabase): set DATABASE_URL to the Supabase Postgres
# connection string, and SUPABASE_URL + SUPABASE_SERVICE_KEY for private file storage.
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_SERVICE_KEY = os.getenv("SUPABASE_SERVICE_KEY", "").strip()
SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "trustvault-private").strip()
HTTP_TRANSPORT: Optional[httpx.BaseTransport] = None  # test hook
MAX_UPLOAD_BYTES = 15 * 1024 * 1024
ALLOWED_EXTENSIONS = {".pdf", ".txt", ".docx", ".png", ".jpg", ".jpeg", ".csv"}
SECRET_KEY = os.getenv("TRUSTVAULT_SECRET_KEY", "CHANGE-ME-before-deployment-" + secrets.token_urlsafe(24))
COOKIE_NAME = "trustvault_session"
SESSION_MAX_AGE = 60 * 60 * 12
serializer = URLSafeTimedSerializer(SECRET_KEY, salt="trustvault-session-v1")

IntegrityError = (sqlite3.IntegrityError,) + ((psycopg.IntegrityError,) if psycopg else ())
DatabaseError = (sqlite3.DatabaseError,) + ((psycopg.DatabaseError,) if psycopg else ())


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    ensure_bucket()
    yield
    close_pool()


app = FastAPI(title="TrustVault", version="1.1.0", docs_url="/api/docs", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE_DIR / "app" / "static"), name="static")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Database: one adapter so identical SQL runs on SQLite (local) and PostgreSQL.
# ---------------------------------------------------------------------------

def use_postgres() -> bool:
    return bool(DATABASE_URL)


_pool = None


def get_pool():
    global _pool
    if _pool is None:
        if psycopg is None:
            raise RuntimeError("DATABASE_URL is set but psycopg is not installed")
        _pool = ConnectionPool(
            DATABASE_URL, min_size=1, max_size=5, timeout=30, max_lifetime=1800,
            kwargs={"row_factory": dict_row, "prepare_threshold": None},  # pooler-friendly
            check=ConnectionPool.check_connection, open=True,
        )
    return _pool


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


class Database:
    """Minimal adapter: SQL is written with '?' placeholders for both back ends."""

    def __init__(self, conn, postgres: bool):
        self.conn = conn
        self.postgres = postgres

    def execute(self, sql: str, params=()):
        if self.postgres:
            sql = sql.replace("?", "%s")
        return self.conn.execute(sql, params)


def get_sqlite() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def db_session():
    if use_postgres():
        with get_pool().connection() as conn:  # commits on success, rolls back on error
            yield Database(conn, True)
        return
    conn = get_sqlite()
    try:
        yield Database(conn, False)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
    original_name TEXT NOT NULL, storage_name TEXT NOT NULL UNIQUE,
    content_type TEXT NOT NULL, size_bytes INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS shares (
    id TEXT PRIMARY KEY, document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL REFERENCES users(id), recipient_id TEXT NOT NULL REFERENCES users(id),
    permission TEXT NOT NULL CHECK(permission IN ('view','download')),
    created_at TEXT NOT NULL, revoked_at TEXT,
    UNIQUE(document_id, recipient_id)
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT REFERENCES users(id),
    actor_name TEXT NOT NULL, action TEXT NOT NULL, document_id TEXT,
    document_name TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '{}',
    occurred_at TEXT NOT NULL, previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shares_recipient ON shares(recipient_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_docs_owner ON documents(owner_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_doc ON audit_events(document_id, id);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
"""

POSTGRES_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, username TEXT NOT NULL,
        password_hash TEXT NOT NULL, created_at TEXT NOT NULL)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_ci ON users (lower(username))",
    """CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL, expires_at BIGINT NOT NULL, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS documents (
        id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
        original_name TEXT NOT NULL, storage_name TEXT NOT NULL UNIQUE,
        content_type TEXT NOT NULL, size_bytes BIGINT NOT NULL, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS shares (
        id TEXT PRIMARY KEY, document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
        owner_id TEXT NOT NULL REFERENCES users(id), recipient_id TEXT NOT NULL REFERENCES users(id),
        permission TEXT NOT NULL CHECK(permission IN ('view','download')),
        created_at TEXT NOT NULL, revoked_at TEXT,
        UNIQUE(document_id, recipient_id))""",
    """CREATE TABLE IF NOT EXISTS audit_events (
        id BIGSERIAL PRIMARY KEY, actor_id TEXT REFERENCES users(id),
        actor_name TEXT NOT NULL, action TEXT NOT NULL, document_id TEXT,
        document_name TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '{}',
        occurred_at TEXT NOT NULL, previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_shares_recipient ON shares(recipient_id, revoked_at)",
    "CREATE INDEX IF NOT EXISTS idx_docs_owner ON documents(owner_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_audit_doc ON audit_events(document_id, id)",
    """CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'audit events are append-only'; END;
       $$ LANGUAGE plpgsql""",
    "DROP TRIGGER IF EXISTS audit_no_update ON audit_events",
    "DROP TRIGGER IF EXISTS audit_no_delete ON audit_events",
    """CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events
       FOR EACH ROW EXECUTE FUNCTION audit_append_only()""",
    """CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
       FOR EACH ROW EXECUTE FUNCTION audit_append_only()""",
]


def init_db() -> None:
    if use_postgres():
        with get_pool().connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(727274)")  # one schema setup at a time
            for statement in POSTGRES_SCHEMA:
                conn.execute(statement)
        return
    with db_session() as db:
        db.conn.executescript(SQLITE_SCHEMA)


# ---------------------------------------------------------------------------
# File storage: local private folder, or a PRIVATE Supabase Storage bucket.
# Files are never public; every read goes through the permission-checked API.
# ---------------------------------------------------------------------------

def supabase_enabled() -> bool:
    return bool(SUPABASE_URL and SUPABASE_SERVICE_KEY)


def _sb_client() -> httpx.Client:
    return httpx.Client(
        timeout=60, transport=HTTP_TRANSPORT,
        headers={"Authorization": f"Bearer {SUPABASE_SERVICE_KEY}", "apikey": SUPABASE_SERVICE_KEY},
    )


def _object_url(name: str) -> str:
    return f"{SUPABASE_URL}/storage/v1/object/{quote(SUPABASE_BUCKET)}/{quote(name)}"


def ensure_bucket() -> None:
    """Create the private bucket if missing. Best effort: an existing bucket is fine."""
    if not supabase_enabled():
        return
    try:
        with _sb_client() as c:
            r = c.post(f"{SUPABASE_URL}/storage/v1/bucket",
                       json={"id": SUPABASE_BUCKET, "name": SUPABASE_BUCKET, "public": False})
        if r.status_code not in (200, 201, 400, 409):
            log.warning("Could not create storage bucket (%s): %s", r.status_code, r.text[:200])
    except httpx.HTTPError as exc:
        log.warning("Could not reach Supabase Storage at startup: %s", exc)


def storage_put(name: str, content: bytes) -> None:
    if not supabase_enabled():
        STORAGE_DIR.mkdir(parents=True, exist_ok=True)
        (STORAGE_DIR / name).write_bytes(content)
        return
    try:
        with _sb_client() as c:
            r = c.post(_object_url(name), content=content,
                       headers={"Content-Type": "application/octet-stream", "x-upsert": "false"})
    except httpx.HTTPError as exc:
        log.error("Supabase upload failed: %s", exc)
        raise HTTPException(502, "File storage is temporarily unavailable")
    if r.status_code not in (200, 201):
        log.error("Supabase upload rejected (%s): %s", r.status_code, r.text[:200])
        raise HTTPException(502, "File storage is temporarily unavailable")


def storage_get(name: str) -> Optional[bytes]:
    if not supabase_enabled():
        path = STORAGE_DIR / name
        return path.read_bytes() if path.is_file() else None
    try:
        with _sb_client() as c:
            r = c.get(_object_url(name))
    except httpx.HTTPError as exc:
        log.error("Supabase download failed: %s", exc)
        raise HTTPException(502, "File storage is temporarily unavailable")
    if r.status_code == 200:
        return r.content
    if r.status_code in (400, 404):
        return None
    log.error("Supabase download rejected (%s): %s", r.status_code, r.text[:200])
    raise HTTPException(502, "File storage is temporarily unavailable")


def storage_delete(name: str) -> None:
    if not supabase_enabled():
        (STORAGE_DIR / name).unlink(missing_ok=True)
        return
    try:
        with _sb_client() as c:
            c.delete(_object_url(name))
    except httpx.HTTPError as exc:  # the DB record is already gone; log the orphan
        log.error("Could not delete stored object %s: %s", name, exc)


# ---------------------------------------------------------------------------
# Security helpers
# ---------------------------------------------------------------------------

def password_hash(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + ":" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, expected = stored.split(":", 1)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def audit(db: Database, actor_id: Optional[str], actor_name: str,
          action: str, document_id: Optional[str] = None, document_name: str = "",
          details: Optional[dict] = None) -> None:
    if db.postgres:  # serialise writers so the hash chain cannot fork
        db.execute("LOCK TABLE audit_events IN EXCLUSIVE MODE")
    previous = db.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    previous_hash = previous["event_hash"] if previous else "0" * 64
    occurred_at = now_iso()
    payload = {
        "actor_id": actor_id, "actor_name": actor_name, "action": action,
        "document_id": document_id, "document_name": document_name,
        "details": details or {}, "occurred_at": occurred_at,
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    event_hash = hashlib.sha256(canonical.encode()).hexdigest()
    db.execute("""INSERT INTO audit_events
        (actor_id, actor_name, action, document_id, document_name, details, occurred_at, previous_hash, event_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (actor_id, actor_name, action, document_id, document_name,
         json.dumps(details or {}, sort_keys=True), occurred_at, previous_hash, event_hash))


def current_user(request: Request):
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        payload = serializer.loads(token, max_age=SESSION_MAX_AGE)
        sid, nonce = payload["sid"], payload["nonce"]
    except (BadSignature, KeyError, TypeError):
        return None
    with db_session() as db:
        row = db.execute("""SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
            WHERE s.id=? AND s.token_hash=? AND s.expires_at>?""",
            (sid, hashlib.sha256(nonce.encode()).hexdigest(), int(time.time()))).fetchone()
        return row


def require_user(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(401, "Please log in to continue")
    return user


def safe_name(name: str) -> str:
    # Strip path components from Windows and POSIX uploads, then remove control chars.
    name = name.replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:\\"|?*')
    return name[:180] or "document"


def document_access(db: Database, user_id: str, document_id: str):
    doc = db.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
    if not doc:
        raise HTTPException(404, "Document not found")
    if doc["owner_id"] == user_id:
        return doc, None
    share = db.execute("""SELECT * FROM shares WHERE document_id=? AND recipient_id=? AND revoked_at IS NULL""",
                       (document_id, user_id)).fetchone()
    if not share:
        raise HTTPException(404, "Document not found")
    return doc, share


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    return HTMLResponse((BASE_DIR / "app" / "static" / "index.html").read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "TrustVault", "version": "1.1.0",
            "database": "postgres" if use_postgres() else "sqlite",
            "storage": "supabase" if supabase_enabled() else "local"}


@app.post("/api/register")
def register(username: str = Form(...), password: str = Form(...)) -> dict:
    username = username.strip()
    if len(username) < 3 or len(username) > 32 or not username.replace("_", "").isalnum():
        raise HTTPException(400, "Username must be 3–32 letters, numbers or underscores")
    if len(password) < 10:
        raise HTTPException(400, "Use a password with at least 10 characters")
    user_id = str(uuid.uuid4())
    try:
        with db_session() as db:
            db.execute("INSERT INTO users(id,username,password_hash,created_at) VALUES(?,?,?,?)",
                       (user_id, username, password_hash(password), now_iso()))
            audit(db, user_id, username, "register")
    except IntegrityError:
        raise HTTPException(409, "That username is already taken")
    return {"message": "Account created. Please log in."}


@app.post("/api/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)) -> JSONResponse:
    with db_session() as db:
        user = db.execute("SELECT * FROM users WHERE lower(username)=lower(?)", (username.strip(),)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            raise HTTPException(401, "Username or password is incorrect")
        sid, nonce = str(uuid.uuid4()), secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)",
                   (sid, user["id"], hashlib.sha256(nonce.encode()).hexdigest(), int(time.time()) + SESSION_MAX_AGE, now_iso()))
        audit(db, user["id"], user["username"], "login")
    token = serializer.dumps({"sid": sid, "nonce": nonce})
    response = JSONResponse({"message": "Welcome back", "username": user["username"]})
    response.set_cookie(COOKIE_NAME, token, httponly=True, samesite="strict", secure=os.getenv("TRUSTVAULT_HTTPS", "0") == "1", max_age=SESSION_MAX_AGE, path="/")
    return response


@app.post("/api/logout")
def logout(request: Request) -> JSONResponse:
    user = require_user(request)
    token = request.cookies.get(COOKIE_NAME, "")
    try:
        payload = serializer.loads(token, max_age=SESSION_MAX_AGE)
        sid = payload["sid"]
    except Exception:
        sid = ""
    with db_session() as db:
        db.execute("DELETE FROM sessions WHERE id=?", (sid,))
        audit(db, user["id"], user["username"], "logout")
    response = JSONResponse({"message": "Logged out"})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


@app.get("/api/me")
def me(request: Request) -> dict:
    user = require_user(request)
    return {"id": user["id"], "username": user["username"]}


@app.post("/api/documents")
def upload_document(request: Request, file: UploadFile = File(...)) -> dict:
    user = require_user(request)
    original_name = safe_name(file.filename or "document")
    if Path(original_name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise HTTPException(400, "File type not allowed. Supported: PDF, TXT, DOCX, PNG, JPG and CSV")
    content = file.file.read(MAX_UPLOAD_BYTES + 1)
    if not content:
        raise HTTPException(400, "The file is empty")
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Maximum file size is 15 MB")
    doc_id, storage_name = str(uuid.uuid4()), secrets.token_hex(24)
    storage_put(storage_name, content)
    content_type = mimetypes.guess_type(original_name)[0] or "application/octet-stream"
    try:
        with db_session() as db:
            db.execute("""INSERT INTO documents(id,owner_id,original_name,storage_name,content_type,size_bytes,created_at)
                VALUES(?,?,?,?,?,?,?)""", (doc_id, user["id"], original_name, storage_name, content_type, len(content), now_iso()))
            audit(db, user["id"], user["username"], "upload", doc_id, original_name, {"size_bytes": len(content)})
    except Exception:
        storage_delete(storage_name)
        raise
    return {"id": doc_id, "name": original_name, "size_bytes": len(content), "message": "Uploaded privately"}


@app.get("/api/documents")
def list_documents(request: Request) -> dict:
    user = require_user(request)
    with db_session() as db:
        owned = db.execute("""SELECT d.*, 'owner' AS access, NULL AS shared_by FROM documents d
            WHERE d.owner_id=? ORDER BY d.created_at DESC""", (user["id"],)).fetchall()
        shared = db.execute("""SELECT d.*, s.permission AS access, u.username AS shared_by FROM documents d
            JOIN shares s ON s.document_id=d.id JOIN users u ON u.id=d.owner_id
            WHERE s.recipient_id=? AND s.revoked_at IS NULL ORDER BY s.created_at DESC""", (user["id"],)).fetchall()
    def item(row) -> dict:
        return {"id": row["id"], "name": row["original_name"], "size_bytes": row["size_bytes"],
                "created_at": row["created_at"], "access": row["access"], "shared_by": row["shared_by"]}
    return {"owned": [item(r) for r in owned], "shared": [item(r) for r in shared]}


@app.get("/api/users")
def users(request: Request) -> dict:
    user = require_user(request)
    with db_session() as db:
        rows = db.execute("SELECT id,username FROM users WHERE id<>? ORDER BY lower(username)", (user["id"],)).fetchall()
    return {"users": [dict(r) for r in rows]}


@app.post("/api/documents/{document_id}/shares")
def share_document(request: Request, document_id: str, username: str = Form(...), permission: str = Form(...)) -> dict:
    user = require_user(request)
    if permission not in {"view", "download"}:
        raise HTTPException(400, "Permission must be view or download")
    with db_session() as db:
        doc = db.execute("SELECT * FROM documents WHERE id=? AND owner_id=?", (document_id, user["id"])).fetchone()
        if not doc:
            raise HTTPException(404, "Document not found or you are not its owner")
        recipient = db.execute("SELECT * FROM users WHERE lower(username)=lower(?)", (username.strip(),)).fetchone()
        if not recipient:
            raise HTTPException(404, "Recipient account not found")
        if recipient["id"] == user["id"]:
            raise HTTPException(400, "You already own this document")
        existing = db.execute("SELECT * FROM shares WHERE document_id=? AND recipient_id=?", (document_id, recipient["id"])).fetchone()
        if existing:
            db.execute("UPDATE shares SET permission=?, revoked_at=NULL, created_at=? WHERE id=?", (permission, now_iso(), existing["id"]))
        else:
            db.execute("INSERT INTO shares(id,document_id,owner_id,recipient_id,permission,created_at) VALUES(?,?,?,?,?,?)",
                       (str(uuid.uuid4()), document_id, user["id"], recipient["id"], permission, now_iso()))
        audit(db, user["id"], user["username"], "share", document_id, doc["original_name"],
              {"recipient": recipient["username"], "permission": permission})
    return {"message": f"Shared with {recipient['username']} ({permission})"}


@app.get("/api/documents/{document_id}/shares")
def list_shares(request: Request, document_id: str) -> dict:
    user = require_user(request)
    with db_session() as db:
        doc = db.execute("SELECT * FROM documents WHERE id=? AND owner_id=?", (document_id, user["id"])).fetchone()
        if not doc:
            raise HTTPException(404, "Document not found or you are not its owner")
        rows = db.execute("""SELECT s.id,s.permission,s.created_at,s.revoked_at,u.username FROM shares s
            JOIN users u ON u.id=s.recipient_id WHERE s.document_id=? ORDER BY s.created_at DESC""", (document_id,)).fetchall()
    return {"shares": [dict(r) for r in rows]}


@app.delete("/api/shares/{share_id}")
def revoke_share(request: Request, share_id: str) -> dict:
    user = require_user(request)
    with db_session() as db:
        row = db.execute("""SELECT s.*,d.original_name FROM shares s JOIN documents d ON d.id=s.document_id
            WHERE s.id=? AND s.owner_id=? AND d.owner_id=?""", (share_id, user["id"], user["id"])).fetchone()
        if not row:
            raise HTTPException(404, "Share not found or you are not its owner")
        if row["revoked_at"] is None:
            db.execute("UPDATE shares SET revoked_at=? WHERE id=?", (now_iso(), share_id))
            audit(db, user["id"], user["username"], "revoke", row["document_id"], row["original_name"], {"share_id": share_id})
    return {"message": "Access revoked immediately"}


def serve_document(request: Request, document_id: str, download: bool) -> Response:
    user = require_user(request)
    with db_session() as db:
        doc, share = document_access(db, user["id"], document_id)
        if download and share and share["permission"] != "download":
            raise HTTPException(403, "Your permission allows viewing only")
        action = "download" if download else "view"
        audit(db, user["id"], user["username"], action, document_id, doc["original_name"])
        headers = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; sandbox"}
        if not supabase_enabled():
            path = STORAGE_DIR / doc["storage_name"]
            if not path.is_file():
                raise HTTPException(404, "Stored document is unavailable")
            return FileResponse(path, media_type=doc["content_type"], filename=doc["original_name"] if download else None,
                                content_disposition_type="attachment" if download else "inline", headers=headers)
        data = storage_get(doc["storage_name"])
        if data is None:
            raise HTTPException(404, "Stored document is unavailable")
        headers["Content-Disposition"] = (
            f"attachment; filename*=UTF-8''{quote(doc['original_name'])}" if download else "inline")
        return Response(content=data, media_type=doc["content_type"], headers=headers)


@app.get("/api/documents/{document_id}/view")
def view_document(request: Request, document_id: str) -> Response:
    return serve_document(request, document_id, False)


@app.get("/api/documents/{document_id}/download")
def download_document(request: Request, document_id: str) -> Response:
    return serve_document(request, document_id, True)


@app.delete("/api/documents/{document_id}")
def delete_document(request: Request, document_id: str) -> dict:
    user = require_user(request)
    with db_session() as db:
        doc = db.execute("SELECT * FROM documents WHERE id=? AND owner_id=?", (document_id, user["id"])).fetchone()
        if not doc:
            raise HTTPException(404, "Document not found or you are not its owner")
        audit(db, user["id"], user["username"], "delete", document_id, doc["original_name"])
        db.execute("DELETE FROM documents WHERE id=?", (document_id,))
        storage_name = doc["storage_name"]
    storage_delete(storage_name)  # after the database change is committed
    return {"message": "Document deleted"}


@app.get("/api/audit")
def audit_trail(request: Request, document_id: Optional[str] = None) -> dict:
    user = require_user(request)
    with db_session() as db:
        if document_id:
            doc = db.execute("SELECT id FROM documents WHERE id=? AND owner_id=?", (document_id, user["id"])).fetchone()
            if not doc:
                raise HTTPException(404, "Document not found or you are not its owner")
            rows = db.execute("SELECT * FROM audit_events WHERE document_id=? ORDER BY id DESC LIMIT 250", (document_id,)).fetchall()
        else:
            rows = db.execute("""SELECT a.* FROM audit_events a LEFT JOIN documents d ON d.id=a.document_id
                WHERE a.actor_id=? OR d.owner_id=? ORDER BY a.id DESC LIMIT 250""", (user["id"], user["id"])).fetchall()
    return {"events": [{"id": r["id"], "actor": r["actor_name"], "action": r["action"],
                         "document": r["document_name"], "document_id": r["document_id"],
                         "details": json.loads(r["details"]), "occurred_at": r["occurred_at"],
                         "event_hash": r["event_hash"]} for r in rows]}


@app.get("/api/audit/verify")
def verify_audit(request: Request) -> dict:
    user = require_user(request)
    with db_session() as db:
        rows = db.execute("""SELECT a.* FROM audit_events a LEFT JOIN documents d ON d.id=a.document_id
            WHERE a.actor_id=? OR d.owner_id=? ORDER BY a.id ASC""", (user["id"], user["id"])).fetchall()
    checked = 0
    # Verify each selected row's own hash and its predecessor pointer. The global chain is
    # additionally checked across all rows so a removed/reordered event is detected.
    with db_session() as db:
        all_rows = db.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()
    previous = "0" * 64
    valid_global = True
    for r in all_rows:
        payload = {"actor_id": r["actor_id"], "actor_name": r["actor_name"], "action": r["action"],
                   "document_id": r["document_id"], "document_name": r["document_name"],
                   "details": json.loads(r["details"]), "occurred_at": r["occurred_at"],
                   "previous_hash": r["previous_hash"]}
        expected = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if r["previous_hash"] != previous or not hmac.compare_digest(expected, r["event_hash"]):
            valid_global = False
        previous = r["event_hash"]
    checked = len(rows)
    return {"valid": valid_global, "events_checked": checked, "message": "Audit chain is intact" if valid_global else "Audit chain integrity check failed"}
