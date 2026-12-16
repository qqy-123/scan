from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import main, store, traffic

ADMIN_PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "scan.db")
    monkeypatch.setattr(traffic, "SHOT_DIR", tmp_path / "screenshots")
    monkeypatch.setenv("SCAN_INITIAL_ADMIN_PASSWORD", ADMIN_PASSWORD)
    monkeypatch.delenv("SCAN_ALLOW_PRIVATE_NETWORKS", raising=False)
    monkeypatch.delenv("SCAN_COOKIE_SECURE", raising=False)
    store.init()
    store.set_password(ADMIN_PASSWORD)
    return tmp_path


@pytest.fixture
def client(db):
    return TestClient(main.app, base_url="http://testserver")


@pytest.fixture
def logged_in(client):
    response = client.post("/api/login", json={"password": ADMIN_PASSWORD})
    assert response.status_code == 200
    client.headers["Origin"] = "http://testserver"
    return client
