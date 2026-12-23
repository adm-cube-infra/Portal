"""Single PostgreSQL authority. Connect by local peer, or a service-specific DSN."""

import os, threading
from contextlib import contextmanager


def connect(*, named=False):
    import psycopg
    from psycopg.rows import dict_row, tuple_row

    return psycopg.connect(
        os.environ.get("CUBE_PORTAL_DSN", "dbname=cube_portal"),
        connect_timeout=3,
        row_factory=dict_row if named else tuple_row,
    )


def scalar(query, args=()):
    with connect() as db:
        row = db.execute(query, args).fetchone()
        return row[0] if row else None


class Lock:
    """Session scoped so the lock covers external calls and durable phase commits."""

    def __init__(self, key):
        self.key = key
        self.local = threading.local()

    def __enter__(self):
        db = connect()
        try:
            db.autocommit = True
            db.execute("SELECT pg_advisory_lock(71932,%s)", (self.key,))
        except BaseException:
            db.close()
            raise
        self.local.db = db

    def __exit__(self, *exc):
        self.local.db.close()


def pending():
    return scalar("SELECT app FROM link_pending")
