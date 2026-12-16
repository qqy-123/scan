"""Authenticated encryption for credentials managed through the settings API."""

from __future__ import annotations

import os

from cryptography.fernet import Fernet, InvalidToken


class SecretNotConfigured(RuntimeError):
    pass


class SecretCannotDecrypt(RuntimeError):
    pass


def _fernet() -> Fernet:
    raw = os.environ.get("SCAN_MASTER_KEY", "").strip()
    if not raw:
        raise SecretNotConfigured(
            "SCAN_MASTER_KEY is required to store credential values; "
            "generate one with: python -c \"from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())\""
        )
    try:
        return Fernet(raw.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise SecretNotConfigured("SCAN_MASTER_KEY is not a valid Fernet key") from exc


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt(value: str) -> str:
    try:
        return _fernet().decrypt(value.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise SecretCannotDecrypt(
            "a stored credential cannot be decrypted with SCAN_MASTER_KEY"
        ) from exc
