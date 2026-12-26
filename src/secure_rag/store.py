"""SQLite storage for documents and the audit log."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass

_SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS documents (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    quarantined INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS document_roles (
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    role        TEXT NOT NULL,
    PRIMARY KEY (document_id, role)
);
CREATE TABLE IF NOT EXISTS chunks (
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    position    INTEGER NOT NULL,
    text        TEXT NOT NULL,
    PRIMARY KEY (document_id, position)
);
CREATE TABLE IF NOT EXISTS audit (
    seq  INTEGER PRIMARY KEY,
    body TEXT NOT NULL,
    hash TEXT NOT NULL
);
"""

_READABLE = """
    d.quarantined = 0 AND EXISTS (
        SELECT 1 FROM document_roles r WHERE r.document_id = d.id AND r.role IN ({marks})
    )
"""


@dataclass(frozen=True)
class Chunk:
    document_id: str
    title: str
    position: int
    text: str


class Store:
    def __init__(self, path: str) -> None:
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    # --- Documents ---------------------------------------------------------------------------

    def add_document(
        self, title: str, chunks: list[str], roles: Iterable[str], quarantined: bool
    ) -> str:
        doc_id = uuid.uuid4().hex
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO documents VALUES (?, ?, ?)", (doc_id, title, int(quarantined))
            )
            self._db.executemany(
                "INSERT INTO document_roles VALUES (?, ?)", [(doc_id, r) for r in set(roles)]
            )
            self._db.executemany(
                "INSERT INTO chunks VALUES (?, ?, ?)",
                [(doc_id, i, text) for i, text in enumerate(chunks)],
            )
        return doc_id

    def readable_chunks(self, roles: Iterable[str]) -> list[Chunk]:
        """Every chunk these roles may read. Search only ever sees what this returns."""
        return [Chunk(*row) for row in self._select_readable(
            "d.id, d.title, c.position, c.text",
            "documents d JOIN chunks c ON c.document_id = d.id",
            "d.id, c.position",
            roles,
        )]  # fmt: skip

    def readable_documents(self, roles: Iterable[str]) -> list[tuple[str, str]]:
        return self._select_readable("d.id, d.title", "documents d", "d.title, d.id", roles)

    def _select_readable(self, columns: str, tables: str, order: str, roles: Iterable[str]) -> list:
        role_list = sorted(roles)
        if not role_list:
            return []
        # Only the number of placeholders is formatted in. Role names are always bound.
        where = _READABLE.format(marks=",".join("?" * len(role_list)))
        sql = f"SELECT {columns} FROM {tables} WHERE {where} ORDER BY {order}"
        with self._lock:
            return self._db.execute(sql, role_list).fetchall()

    def quarantined_documents(self) -> list[tuple[str, str]]:
        with self._lock:
            return self._db.execute(
                "SELECT id, title FROM documents WHERE quarantined = 1 ORDER BY title, id"
            ).fetchall()

    def release(self, doc_id: str) -> bool:
        with self._lock, self._db:
            cursor = self._db.execute(
                "UPDATE documents SET quarantined = 0 WHERE id = ? AND quarantined = 1", (doc_id,)
            )
            return cursor.rowcount == 1

    def delete(self, doc_id: str) -> bool:
        with self._lock, self._db:
            return self._db.execute("DELETE FROM documents WHERE id = ?", (doc_id,)).rowcount == 1

    # --- Audit log ---------------------------------------------------------------------------

    def log(self, subject: str, action: str, **details: object) -> None:
        """Append an entry whose hash covers the one before it."""
        entry = {"at": time.time(), "subject": subject, "action": action, **details}
        body = json.dumps(entry, sort_keys=True)
        with self._lock, self._db:
            last = self._db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            digest = _chain(last[0] if last else "", body)
            self._db.execute("INSERT INTO audit (body, hash) VALUES (?, ?)", (body, digest))

    def audit_entries(self, limit: int) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, body FROM audit ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
        return [{"seq": seq, **json.loads(body)} for seq, body in rows]

    def audit_intact(self) -> bool:
        """False if an entry was edited or removed from the middle.

        Cutting entries off the end leaves a valid shorter chain, so it is not detected.
        """
        with self._lock:
            rows = self._db.execute("SELECT body, hash FROM audit ORDER BY seq").fetchall()
        previous = ""
        for body, digest in rows:
            if _chain(previous, body) != digest:
                return False
            previous = digest
        return True


def _chain(previous: str, body: str) -> str:
    return hashlib.sha256(f"{previous}\n{body}".encode()).hexdigest()
