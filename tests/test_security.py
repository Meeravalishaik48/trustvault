import io
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(main, "STORAGE_DIR", tmp_path / "storage")
    monkeypatch.setattr(main, "DB_PATH", tmp_path / "data" / "test.sqlite3")
    main.init_db()
    with TestClient(main.app) as c:
        yield c


def register_and_login(client, username):
    r = client.post("/api/register", data={"username": username, "password": "Correct-Horse-123!"})
    assert r.status_code in (200, 409), r.text
    r = client.post("/api/login", data={"username": username, "password": "Correct-Horse-123!"})
    assert r.status_code == 200, r.text


def upload(client, name="brief.txt", body=b"private test content"):
    r = client.post("/api/documents", files={"file": (name, io.BytesIO(body), "text/plain")})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def test_private_document_is_not_reachable_by_another_user(client):
    register_and_login(client, "owner")
    doc_id = upload(client)
    client.post("/api/logout")
    register_and_login(client, "intruder")
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 404
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 404


def test_view_permission_cannot_download(client):
    register_and_login(client, "owner")
    doc_id = upload(client)
    client.post("/api/logout")
    register_and_login(client, "reader")
    client.post("/api/logout")
    register_and_login(client, "owner")
    r = client.post(f"/api/documents/{doc_id}/shares", data={"username": "reader", "permission": "view"})
    assert r.status_code == 200
    client.post("/api/logout")
    register_and_login(client, "reader")
    assert client.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 403


def test_revoke_immediately_blocks_old_document_url(client):
    register_and_login(client, "owner")
    doc_id = upload(client)
    client.post("/api/logout")
    register_and_login(client, "reader")
    client.post("/api/logout")
    register_and_login(client, "owner")
    client.post(f"/api/documents/{doc_id}/shares", data={"username": "reader", "permission": "download"})
    share_id = client.get(f"/api/documents/{doc_id}/shares").json()["shares"][0]["id"]
    client.post("/api/logout")
    register_and_login(client, "reader")
    old_url = f"/api/documents/{doc_id}/view"
    assert client.get(old_url).status_code == 200
    client.post("/api/logout")
    register_and_login(client, "owner")
    assert client.delete(f"/api/shares/{share_id}").status_code == 200
    client.post("/api/logout")
    register_and_login(client, "reader")
    assert client.get(old_url).status_code == 404
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 404


def test_non_owner_cannot_share_or_revoke(client):
    register_and_login(client, "owner")
    doc_id = upload(client)
    client.post("/api/logout")
    register_and_login(client, "reader")
    assert client.post(f"/api/documents/{doc_id}/shares", data={"username": "owner", "permission": "download"}).status_code == 404
    assert client.get(f"/api/documents/{doc_id}/shares").status_code == 404
    assert client.delete(f"/api/documents/{doc_id}").status_code == 404


def test_audit_is_append_only_and_chain_verifies(client):
    register_and_login(client, "owner")
    upload(client)
    assert client.get("/api/audit/verify").json()["valid"] is True
    with main.db_session() as db:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE audit_events SET action='tampered' WHERE id=1")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("DELETE FROM audit_events WHERE id=1")
    assert client.get("/api/audit/verify").json()["valid"] is True


def test_upload_rejects_unsupported_extension_and_oversize(client):
    register_and_login(client, "owner")
    assert client.post("/api/documents", files={"file": ("script.exe", b"x", "application/octet-stream")}).status_code == 400
    too_big = b"x" * (main.MAX_UPLOAD_BYTES + 1)
    assert client.post("/api/documents", files={"file": ("large.txt", too_big, "text/plain")}).status_code == 413
