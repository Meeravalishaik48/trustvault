from __future__ import annotations

import hashlib
import hmac
import json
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

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, URLSafeTimedSerializer

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("TRUSTVAULT_DATA_DIR", BASE_DIR / "data"))
STORAGE_DIR = Path(os.getenv("TRUSTVAULT_STORAGE_DIR", BASE_DIR / "storage"))
DB_PATH = DATA_DIR / "trustvault.sqlite3"
MAX_UPLOAD_BYTES = 15 * 1024 * 1024
ALLOWED_EXTENSIONS = {".pdf", ".txt", ".docx", ".png", ".jpg", ".jpeg", ".csv"}
SECRET_KEY = os.getenv("TRUSTVAULT_SECRET_KEY", "CHANGE-ME-before-deployment-" + secrets.token_urlsafe(24))
COOKIE_NAME = "trustvault_session"
SESSION_MAX_AGE = 60 * 60 * 12
serializer = URLSafeTimedSerializer(SECRET_KEY, salt="trustvault-session-v1")

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="TrustVault", version="1.0.0", docs_url="/api/docs", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE_DIR / "app" / "static"), name="static")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def db_session():
    conn = get_db()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db_session() as db:
        db.executescript("""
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
        """)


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


def audit(db: sqlite3.Connection, actor_id: Optional[str], actor_name: str,
          action: str, document_id: Optional[str] = None, document_name: str = "",
          details: Optional[dict] = None) -> None:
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


def current_user(request: Request) -> Optional[sqlite3.Row]:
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


def require_user(request: Request) -> sqlite3.Row:
    user = current_user(request)
    if not user:
        raise HTTPException(401, "Please log in to continue")
    return user


def safe_name(name: str) -> str:
    # Strip path components from Windows and POSIX uploads, then remove control chars.
    name = name.replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:\\"|?*')
    return name[:180] or "document"


def document_access(db: sqlite3.Connection, user_id: str, document_id: str) -> tuple[sqlite3.Row, Optional[sqlite3.Row]]:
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


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    return HTMLResponse((BASE_DIR / "app" / "static" / "index.html").read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "TrustVault", "version": "1.0.0"}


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
    except sqlite3.IntegrityError:
        raise HTTPException(409, "That username is already taken")
    return {"message": "Account created. Please log in."}


@app.post("/api/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)) -> JSONResponse:
    with db_session() as db:
        user = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username.strip(),)).fetchone()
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
async def upload_document(request: Request, file: UploadFile = File(...)) -> dict:
    user = require_user(request)
    original_name = safe_name(file.filename or "document")
    if Path(original_name).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise HTTPException(400, "File type not allowed. Supported: PDF, TXT, DOCX, PNG, JPG and CSV")
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if not content:
        raise HTTPException(400, "The file is empty")
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Maximum file size is 15 MB")
    doc_id, storage_name = str(uuid.uuid4()), secrets.token_hex(24)
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    (STORAGE_DIR / storage_name).write_bytes(content)
    content_type = mimetypes.guess_type(original_name)[0] or "application/octet-stream"
    try:
        with db_session() as db:
            db.execute("""INSERT INTO documents(id,owner_id,original_name,storage_name,content_type,size_bytes,created_at)
                VALUES(?,?,?,?,?,?,?)""", (doc_id, user["id"], original_name, storage_name, content_type, len(content), now_iso()))
            audit(db, user["id"], user["username"], "upload", doc_id, original_name, {"size_bytes": len(content)})
    except Exception:
        (STORAGE_DIR / storage_name).unlink(missing_ok=True)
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
    def item(row: sqlite3.Row) -> dict:
        return {"id": row["id"], "name": row["original_name"], "size_bytes": row["size_bytes"],
                "created_at": row["created_at"], "access": row["access"], "shared_by": row["shared_by"]}
    return {"owned": [item(r) for r in owned], "shared": [item(r) for r in shared]}


@app.get("/api/users")
def users(request: Request) -> dict:
    user = require_user(request)
    with db_session() as db:
        rows = db.execute("SELECT id,username FROM users WHERE id<>? ORDER BY username COLLATE NOCASE", (user["id"],)).fetchall()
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
        recipient = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username.strip(),)).fetchone()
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
        path = STORAGE_DIR / doc["storage_name"]
        if not path.is_file():
            raise HTTPException(404, "Stored document is unavailable")
        disposition = "attachment" if download else "inline"
        headers = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; sandbox"}
        return FileResponse(path, media_type=doc["content_type"], filename=doc["original_name"] if download else None,
                            content_disposition_type=disposition, headers=headers)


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
        (STORAGE_DIR / doc["storage_name"]).unlink(missing_ok=True)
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
