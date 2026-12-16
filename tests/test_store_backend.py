from __future__ import annotations

from app import store


class _FakeConnection:
    def __init__(self, *, rollback_error: bool = False):
        self.rollback_error = rollback_error
        self.rollbacks = 0

    def rollback(self):
        self.rollbacks += 1
        if self.rollback_error:
            raise RuntimeError("connection lost")


class _FakePool:
    def __init__(self):
        self.returned: list[tuple[object, bool]] = []

    def putconn(self, conn, close=False):
        self.returned.append((conn, close))


def test_pg_compat_rolls_back_and_returns_connection_to_pool():
    conn = _FakeConnection()
    pool = _FakePool()
    wrapper = store._Compat(conn, pool)
    wrapper.close()
    wrapper.close()
    assert conn.rollbacks == 1
    assert pool.returned == [(conn, False)]


def test_pg_compat_discards_connection_when_rollback_fails():
    conn = _FakeConnection(rollback_error=True)
    pool = _FakePool()
    wrapper = store._Compat(conn, pool)
    wrapper.close()
    assert conn.rollbacks == 1
    assert pool.returned == [(conn, True)]
