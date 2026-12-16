from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from app import store
from app.security.secrets import SecretCannotDecrypt, SecretNotConfigured


def test_vendor_keys_are_encrypted_and_not_written_to_settings(db, monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("SCAN_MASTER_KEY", key)
    secret = "vendor-credential-value"

    store.set_settings({"fofa_email": "audit@example.com", "fofa_key": secret})

    conn = store._conn()
    plain = conn.execute("SELECT value FROM settings WHERE key='fofa_key'").fetchone()
    encrypted = conn.execute(
        "SELECT ciphertext FROM encrypted_secrets WHERE name='fofa_key'"
    ).fetchone()["ciphertext"]
    conn.close()
    assert plain is None
    assert secret not in encrypted

    settings = store.get_settings()
    assert settings["fofa_key"] == secret
    assert settings["fofa_email"] == "audit@example.com"


def test_environment_credentials_override_database(db, monkeypatch):
    monkeypatch.setenv("SCAN_MASTER_KEY", Fernet.generate_key().decode())
    store.set_settings({"hunter_key": "stored-value"})
    monkeypatch.setenv("SCAN_HUNTER_KEY", "environment-value")
    assert store.get_settings()["hunter_key"] == "environment-value"


def test_missing_master_key_refuses_to_store_or_decrypt(db, monkeypatch):
    monkeypatch.delenv("SCAN_MASTER_KEY", raising=False)
    with pytest.raises(SecretNotConfigured):
        store.set_settings({"quake_key": "must-not-be-plaintext"})

    monkeypatch.setenv("SCAN_MASTER_KEY", Fernet.generate_key().decode())
    store.set_settings({"quake_key": "stored-value"})
    monkeypatch.setenv("SCAN_MASTER_KEY", Fernet.generate_key().decode())
    with pytest.raises(SecretCannotDecrypt):
        store.get_settings()


def test_legacy_plaintext_keys_are_migrated_during_initialization(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "legacy.db")
    monkeypatch.setenv("SCAN_MASTER_KEY", Fernet.generate_key().decode())
    store.init()
    conn = store._conn()
    conn.execute(store._SET_SQL, ("hunter_key", '"legacy-secret"'))
    conn.commit()
    conn.close()

    store.init()
    conn = store._conn()
    plain = conn.execute("SELECT value FROM settings WHERE key='hunter_key'").fetchone()
    encrypted = conn.execute(
        "SELECT ciphertext FROM encrypted_secrets WHERE name='hunter_key'"
    ).fetchone()
    conn.close()
    assert plain is None
    assert encrypted is not None
    assert store.get_settings()["hunter_key"] == "legacy-secret"
