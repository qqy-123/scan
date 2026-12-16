"""Versioned password hashing with transparent migration from the old format."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

_ALGORITHM = "scrypt"
_N = 2**14
_R = 8
_P = 1
_KEY_LEN = 32


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _derive(password: str, salt: bytes, n: int, r: int, p: int, length: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=length,
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _derive(password, salt, _N, _R, _P, _KEY_LEN)
    return f"{_ALGORITHM}${_N}${_R}${_P}${_b64(salt)}${_b64(digest)}"


def verify_password(encoded: str, password: str) -> tuple[bool, bool]:
    """Return ``(valid, needs_rehash)``.

    Records created by releases before 0.2 are ``salt:sha256``. They remain
    verifiable once so a successful login can immediately replace them with
    a memory-hard hash.
    """
    if encoded.startswith(f"{_ALGORITHM}$"):
        try:
            algorithm, n, r, p, salt_b64, digest_b64 = encoded.split("$")
            if algorithm != _ALGORITHM:
                return False, False
            salt = _unb64(salt_b64)
            expected = _unb64(digest_b64)
            actual = _derive(password, salt, int(n), int(r), int(p), len(expected))
            valid = hmac.compare_digest(actual, expected)
            needs_rehash = (
                int(n) != _N or int(r) != _R or int(p) != _P or len(expected) != _KEY_LEN
            )
            return valid, valid and needs_rehash
        except (ValueError, TypeError):
            return False, False

    try:
        salt, expected_hex = encoded.split(":", 1)
        expected = bytes.fromhex(expected_hex)
        actual = hashlib.sha256((salt + ":" + password).encode("utf-8")).digest()
        valid = hmac.compare_digest(actual, expected)
        return valid, valid
    except ValueError:
        return False, False
