from __future__ import annotations

import sqlite3

from secure_file_manager.core.tracing import traced
from secure_file_manager.db.database import Database
from secure_file_manager.repositories.abstract import (
    ActivityRepositoryAbstract,
    FileRecord,
    FilesRepositoryAbstract,
    User,
    UsersRepositoryAbstract,
)


def _clean_text(user_input: str, *, max_len: int = 256) -> str:
    value = user_input.strip()
    if "\x00" in value:
        raise RuntimeError("NUL byte is not allowed")
    if len(value) > max_len:
        raise RuntimeError("Input is too long")
    return value


def _clean_text_truncate(user_input: str, *, max_len: int) -> str:
    value = user_input.strip()
    if "\x00" in value:
        value = value.replace("\x00", "")
    if len(value) > max_len:
        value = value[: max_len - 3] + "..."
    return value


class UsersRepository(UsersRepositoryAbstract):
    def __init__(self, db: Database) -> None:
        self._db = db

    @traced()
    def create_user(self, username: str, password_hash: str) -> int:
        username_c = _clean_text(username, max_len=64)
        password_hash_c = _clean_text(password_hash, max_len=512)
        with self._db.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?);",
                (username_c, password_hash_c),
            )
            return int(cur.lastrowid)

    @traced()
    def get_by_username(self, username: str) -> User | None:
        username_c = _clean_text(username, max_len=64)
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?;",
                (username_c,),
            ).fetchone()
            if row is None:
                return None
            return User(id=int(row["id"]), username=str(row["username"]), password_hash=str(row["password_hash"]))

    @traced()
    def get_by_id(self, user_id: int) -> User | None:
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE id = ?;",
                (int(user_id),),
            ).fetchone()
            if row is None:
                return None
            return User(id=int(row["id"]), username=str(row["username"]), password_hash=str(row["password_hash"]))


class FilesRepository(FilesRepositoryAbstract):
    def __init__(self, db: Database) -> None:
        self._db = db

    @traced()
    def upsert_file(self, owner_id: int, rel_path: str, kind: str, size_bytes: int) -> None:
        rel_path_c = _clean_text(rel_path, max_len=512)
        kind_c = _clean_text(kind, max_len=16)
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO files (owner_id, rel_path, kind, size_bytes)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(owner_id, rel_path)
                DO UPDATE SET
                    kind = excluded.kind,
                    size_bytes = excluded.size_bytes,
                    updated_at = (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
                """,
                (int(owner_id), rel_path_c, kind_c, int(size_bytes)),
            )

    @traced()
    def delete_file(self, owner_id: int, rel_path: str) -> None:
        rel_path_c = _clean_text(rel_path, max_len=512)
        with self._db.transaction() as conn:
            conn.execute(
                "DELETE FROM files WHERE owner_id = ? AND rel_path = ?;",
                (int(owner_id), rel_path_c),
            )

    @traced()
    def get_file(self, owner_id: int, rel_path: str) -> FileRecord | None:
        rel_path_c = _clean_text(rel_path, max_len=512)
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT id, owner_id, rel_path, kind, size_bytes FROM files WHERE owner_id = ? AND rel_path = ?;",
                (int(owner_id), rel_path_c),
            ).fetchone()
            if row is None:
                return None
            return FileRecord(
                id=int(row["id"]),
                owner_id=int(row["owner_id"]),
                rel_path=str(row["rel_path"]),
                kind=str(row["kind"]),
                size_bytes=int(row["size_bytes"]),
            )

    @traced()
    def list_files(self, owner_id: int) -> list[FileRecord]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT id, owner_id, rel_path, kind, size_bytes FROM files WHERE owner_id = ? ORDER BY rel_path ASC;",
                (int(owner_id),),
            ).fetchall()
            return [
                FileRecord(
                    id=int(r["id"]),
                    owner_id=int(r["owner_id"]),
                    rel_path=str(r["rel_path"]),
                    kind=str(r["kind"]),
                    size_bytes=int(r["size_bytes"]),
                )
                for r in rows
            ]

    @traced()
    def rename_file(self, owner_id: int, old_rel: str, new_rel: str) -> None:
        old_c = _clean_text(old_rel, max_len=512)
        new_c = _clean_text(new_rel, max_len=512)
        with self._db.transaction() as conn:
            res = conn.execute(
                "UPDATE files SET rel_path = ?, updated_at = (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) WHERE owner_id = ? AND rel_path = ?;",
                (new_c, int(owner_id), old_c),
            )
            if res.rowcount == 0:
                raise RuntimeError("File record not found in DB")


class ActivityRepository(ActivityRepositoryAbstract):
    def __init__(self, db: Database) -> None:
        self._db = db

    @traced()
    def log(self, user_id: int | None, action: str, details: str) -> None:
        action_c = _clean_text(action, max_len=64)
        details_c = _clean_text_truncate(details, max_len=4096)
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO activity_log (user_id, action, details) VALUES (?, ?, ?);",
                (int(user_id) if user_id is not None else None, action_c, details_c),
            )

    @traced()
    def tail(self, user_id: int, limit: int) -> list[tuple[str, str, str]]:
        lim = int(limit)
        if lim <= 0 or lim > 200:
            raise RuntimeError("limit must be in range 1..200")
        with self._db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT created_at, action, details
                FROM activity_log
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT ?;
                """,
                (int(user_id), lim),
            ).fetchall()
            return [(str(r["created_at"]), str(r["action"]), str(r["details"])) for r in rows]

