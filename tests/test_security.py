from __future__ import annotations

import hashlib

import pytest
from fastapi.testclient import TestClient

from app import store
from app.security.passwords import hash_password, verify_password
from app.security.sessions import token_hash

ADMIN_PASSWORD = "correct-horse-battery-staple"


def test_passwords_use_salted_scrypt_and_legacy_records_are_migratable():
    first = hash_password(ADMIN_PASSWORD)
    second = hash_password(ADMIN_PASSWORD)
    assert first.startswith("scrypt$")
    assert first != second
    assert verify_password(first, ADMIN_PASSWORD) == (True, False)
    assert verify_password(first, "wrong") == (False, False)

    salt = "legacy-salt"
    legacy = f"{salt}:{hashlib.sha256((salt + ':' + ADMIN_PASSWORD).encode()).hexdigest()}"
    assert verify_password(legacy, ADMIN_PASSWORD) == (True, True)


def test_new_install_refuses_to_create_a_default_password(db, monkeypatch):
    store._kv_set("password", "")
    conn = store._conn()
    conn.execute("DELETE FROM settings WHERE key=?", ("password",))
    conn.commit()
    conn.close()
    monkeypatch.delenv("SCAN_INITIAL_ADMIN_PASSWORD")

    with pytest.raises(RuntimeError, match="SCAN_INITIAL_ADMIN_PASSWORD"):
        store.password_hash()


def test_session_is_opaque_stored_hashed_and_expires(db):
    token = "not-persisted-as-plaintext"
    store.create_session(60, token)
    assert store.validate_session(token) == token_hash(token)

    conn = store._conn()
    stored = conn.execute("SELECT token_hash FROM sessions").fetchone()["token_hash"]
    conn.close()
    assert stored == token_hash(token)
    assert token not in stored

    store.create_session(0, "expired-token")
    assert store.validate_session("expired-token") is None


def test_api_and_screenshots_require_a_valid_session(client, db):
    assert client.get("/api/session").status_code == 401
    assert client.get("/screenshots/private.png").status_code == 401
    assert client.post("/api/login", json={"password": "wrong"}).status_code == 401


def test_login_uses_httponly_session_cookie(client):
    response = client.post("/api/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200
    assert response.json() == {"ok": True}
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=lax" in cookie
    assert "scan_session=" in cookie
    assert client.get("/api/session").json() == {"authenticated": True}
    assert client.get("/screenshots/private.png").status_code == 404


def test_cookie_authenticated_writes_are_origin_checked(logged_in):
    cross_site = logged_in.post("/api/logout", headers={"Origin": "https://attacker.invalid"})
    assert cross_site.status_code == 403
    assert logged_in.get("/api/session").status_code == 200

    same_site = logged_in.post("/api/logout", headers={"Origin": "http://testserver"})
    assert same_site.status_code == 200
    assert logged_in.get("/api/session").status_code == 401


def test_password_change_revokes_every_session(client, db):
    first = client.post("/api/login", json={"password": ADMIN_PASSWORD})
    second = TestClient(client.app, base_url="http://testserver")
    second.cookies.update(client.cookies)
    assert first.status_code == 200
    assert second.get("/api/session").status_code == 200

    store.set_password("a-new-long-password-value")
    assert client.get("/api/session").status_code == 401
    assert second.get("/api/session").status_code == 401


def test_secure_cookie_is_enabled_when_configured(client, monkeypatch):
    monkeypatch.setenv("SCAN_COOKIE_SECURE", "true")
    response = client.post("/api/login", json={"password": ADMIN_PASSWORD})
    assert "Secure" in response.headers["set-cookie"]


def test_login_failures_are_durably_throttled(client, db):
    body = {"password": "incorrect-password"}
    for _ in range(4):
        assert client.post("/api/login", json=body).status_code == 401
    blocked = client.post("/api/login", json=body)
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 60
    assert client.post(
        "/api/login", json={"password": ADMIN_PASSWORD}
    ).status_code == 429
