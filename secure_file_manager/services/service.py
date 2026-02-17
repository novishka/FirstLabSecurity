from __future__ import annotations

import json
import os
import shutil
import tempfile
import zipfile
from contextlib import ExitStack
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from secure_file_manager.core.settings import Settings
from secure_file_manager.core.tracing import traced
from secure_file_manager.repositories.abstract import (
    ActivityRepositoryAbstract,
    FilesRepositoryAbstract,
    UsersRepositoryAbstract,
)
from secure_file_manager.security.locks import LockManager
from secure_file_manager.security.paths import SecurityError, UserSandbox, normalize_rel_path
from secure_file_manager.security.serialization import safe_json_loads, safe_xml_parse
from secure_file_manager.security.zip_safety import ZipSafetyLimits, validate_zip_for_extract
from secure_file_manager.services.abstract import AuthServiceAbstract, FileServiceAbstract, Session


def _detect_kind(rel_path: str, explicit_kind: str | None = None) -> str:
    if explicit_kind is not None:
        return explicit_kind
    p = normalize_rel_path(rel_path)
    suffix = p.suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix == ".xml":
        return "xml"
    if suffix == ".zip":
        return "zip"
    return "text"


def _ensure_within_limit(data: bytes, *, max_bytes: int, what: str) -> None:
    if len(data) > max_bytes:
        raise SecurityError(f"{what} exceeds max allowed size")


class AuthService(AuthServiceAbstract):
    def __init__(
        self,
        users_repo: UsersRepositoryAbstract,
        activity_repo: ActivityRepositoryAbstract,
    ) -> None:
        self._users_repo = users_repo
        self._activity_repo = activity_repo
        self._ph = PasswordHasher()

    @traced()
    def register(self, username: str, password: str) -> Session:
        if self._users_repo.get_by_username(username) is not None:
            raise RuntimeError("Username already exists")
        if len(password) < 8:
            raise RuntimeError("Password must be at least 8 characters")
        pw_hash = self._ph.hash(password)
        user_id = self._users_repo.create_user(username=username, password_hash=pw_hash)
        self._activity_repo.log(user_id, "register", json.dumps({"username": username}, ensure_ascii=False))
        return Session(user_id=user_id, username=username)

    @traced()
    def login(self, username: str, password: str) -> Session:
        user = self._users_repo.get_by_username(username)
        if user is None:
            self._activity_repo.log(None, "login_failed", json.dumps({"username": username}, ensure_ascii=False))
            raise RuntimeError("Invalid credentials")
        try:
            self._ph.verify(user.password_hash, password)
        except VerifyMismatchError:
            self._activity_repo.log(user.id, "login_failed", json.dumps({"username": username}, ensure_ascii=False))
            raise RuntimeError("Invalid credentials") from None

        self._activity_repo.log(user.id, "login", json.dumps({"username": username}, ensure_ascii=False))
        return Session(user_id=user.id, username=user.username)


class FileService(FileServiceAbstract):
    def __init__(
        self,
        settings: Settings,
        files_repo: FilesRepositoryAbstract,
        activity_repo: ActivityRepositoryAbstract,
        lock_manager: LockManager,
    ) -> None:
        self._settings = settings
        self._files_repo = files_repo
        self._activity_repo = activity_repo
        self._locks = lock_manager
        self._root = Path(settings.root_dir)

    def _sandbox(self, session: Session) -> UserSandbox:
        sb = UserSandbox(root_dir=self._root, user_id=session.user_id)
        sb.ensure_user_root()
        return sb

    def _atomic_write_bytes(self, dest: Path, data: bytes) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, dest)
        finally:
            try:
                if os.path.exists(tmp_name):
                    os.remove(tmp_name)
            except OSError:
                pass

    @traced()
    def list_files(self, session: Session) -> list[tuple[str, str, int]]:
        files = self._files_repo.list_files(session.user_id)
        self._activity_repo.log(session.user_id, "list_files", "{}")
        return [(f.rel_path, f.kind, f.size_bytes) for f in files]

    @traced()
    def read_text(self, session: Session, rel_path: str) -> str:
        rec = self._files_repo.get_file(session.user_id, rel_path)
        if rec is None:
            raise RuntimeError("Not found or not authorized")

        sb = self._sandbox(session)
        abs_path = sb.resolve_user_path(rec.rel_path)

        with self._locks.lock_for_path(abs_path):
            if not abs_path.exists() or not abs_path.is_file():
                raise RuntimeError("File missing on disk")
            data = abs_path.read_bytes()

        _ensure_within_limit(data, max_bytes=self._settings.max_file_bytes, what="File")

        kind = rec.kind
        text = data.decode("utf-8", errors="strict")
        if kind == "json":
            _ = safe_json_loads(text, max_bytes=self._settings.max_file_bytes, max_depth=self._settings.max_json_depth)
        elif kind == "xml":
            _ = safe_xml_parse(text, max_bytes=self._settings.max_file_bytes)

        self._activity_repo.log(
            session.user_id,
            "read",
            json.dumps({"rel_path": rec.rel_path, "kind": kind}, ensure_ascii=False),
        )
        return text

    @traced()
    def write_text(self, session: Session, rel_path: str, content: str, kind: str) -> None:
        sb = self._sandbox(session)
        abs_path = sb.resolve_user_path(rel_path)

        data = content.encode("utf-8", errors="strict")
        _ensure_within_limit(data, max_bytes=self._settings.max_file_bytes, what="Content")

        detected_kind = _detect_kind(rel_path, explicit_kind=kind)
        if detected_kind not in {"text", "json", "xml", "zip"}:
            raise RuntimeError("Unsupported file kind")
        if detected_kind == "zip":
            raise RuntimeError("Use zip_create for ZIP archives")

        if detected_kind == "json":
            _ = safe_json_loads(content, max_bytes=self._settings.max_file_bytes, max_depth=self._settings.max_json_depth)
        elif detected_kind == "xml":
            _ = safe_xml_parse(content, max_bytes=self._settings.max_file_bytes)

        with self._locks.lock_for_path(abs_path):
            self._atomic_write_bytes(abs_path, data)

        self._files_repo.upsert_file(
            owner_id=session.user_id,
            rel_path=normalize_rel_path(rel_path).as_posix(),
            kind=detected_kind,
            size_bytes=len(data),
        )
        self._activity_repo.log(
            session.user_id,
            "write",
            json.dumps({"rel_path": normalize_rel_path(rel_path).as_posix(), "kind": detected_kind, "bytes": len(data)}, ensure_ascii=False),
        )

    @traced()
    def delete(self, session: Session, rel_path: str) -> None:
        rec = self._files_repo.get_file(session.user_id, rel_path)
        if rec is None:
            raise RuntimeError("Not found or not authorized")
        sb = self._sandbox(session)
        abs_path = sb.resolve_user_path(rec.rel_path)
        with self._locks.lock_for_path(abs_path):
            try:
                if abs_path.exists():
                    abs_path.unlink()
            finally:
                self._files_repo.delete_file(session.user_id, rec.rel_path)
        self._activity_repo.log(session.user_id, "delete", json.dumps({"rel_path": rec.rel_path}, ensure_ascii=False))

    @traced()
    def copy(self, session: Session, src_rel: str, dst_rel: str) -> None:
        src_rec = self._files_repo.get_file(session.user_id, src_rel)
        if src_rec is None:
            raise RuntimeError("Source not found or not authorized")
        sb = self._sandbox(session)
        src_abs = sb.resolve_user_path(src_rec.rel_path)
        dst_abs = sb.resolve_user_path(dst_rel)

        lock_a, lock_b = sorted([src_abs, dst_abs], key=lambda p: str(p))
        with self._locks.lock_for_path(lock_a), self._locks.lock_for_path(lock_b):
            if not src_abs.exists():
                raise RuntimeError("Source missing on disk")
            data = src_abs.read_bytes()
            _ensure_within_limit(data, max_bytes=self._settings.max_file_bytes, what="File")
            dst_abs.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_abs, dst_abs)  # safe copy (no shell)

        kind = src_rec.kind
        self._files_repo.upsert_file(
            owner_id=session.user_id,
            rel_path=normalize_rel_path(dst_rel).as_posix(),
            kind=kind,
            size_bytes=int(dst_abs.stat().st_size) if dst_abs.exists() else len(data),
        )
        self._activity_repo.log(
            session.user_id,
            "copy",
            json.dumps({"src": src_rec.rel_path, "dst": normalize_rel_path(dst_rel).as_posix()}, ensure_ascii=False),
        )

    @traced()
    def move(self, session: Session, src_rel: str, dst_rel: str) -> None:
        src_rec = self._files_repo.get_file(session.user_id, src_rel)
        if src_rec is None:
            raise RuntimeError("Source not found or not authorized")
        sb = self._sandbox(session)
        src_abs = sb.resolve_user_path(src_rec.rel_path)
        dst_abs = sb.resolve_user_path(dst_rel)

        lock_a, lock_b = sorted([src_abs, dst_abs], key=lambda p: str(p))
        with self._locks.lock_for_path(lock_a), self._locks.lock_for_path(lock_b):
            if not src_abs.exists():
                raise RuntimeError("Source missing on disk")
            dst_abs.parent.mkdir(parents=True, exist_ok=True)
            os.replace(src_abs, dst_abs)

        self._files_repo.rename_file(
            owner_id=session.user_id,
            old_rel=src_rec.rel_path,
            new_rel=normalize_rel_path(dst_rel).as_posix(),
        )
        self._activity_repo.log(
            session.user_id,
            "move",
            json.dumps({"src": src_rec.rel_path, "dst": normalize_rel_path(dst_rel).as_posix()}, ensure_ascii=False),
        )

    @traced()
    def zip_list(self, session: Session, zip_rel: str) -> list[tuple[str, int, int]]:
        rec = self._files_repo.get_file(session.user_id, zip_rel)
        if rec is None or rec.kind != "zip":
            raise RuntimeError("ZIP not found or not authorized")
        sb = self._sandbox(session)
        abs_path = sb.resolve_user_path(rec.rel_path)

        with self._locks.lock_for_path(abs_path):
            with zipfile.ZipFile(abs_path, "r") as zf:
                out: list[tuple[str, int, int]] = []
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    out.append((info.filename, int(info.file_size), int(info.compress_size)))

        self._activity_repo.log(session.user_id, "zip_list", json.dumps({"zip": rec.rel_path}, ensure_ascii=False))
        return out

    @traced()
    def zip_extract(self, session: Session, zip_rel: str, dst_dir_rel: str) -> None:
        rec = self._files_repo.get_file(session.user_id, zip_rel)
        if rec is None or rec.kind != "zip":
            raise RuntimeError("ZIP not found or not authorized")

        sb = self._sandbox(session)
        zip_abs = sb.resolve_user_path(rec.rel_path)
        dst_dir = sb.resolve_user_path(dst_dir_rel)

        limits = ZipSafetyLimits(
            max_files=self._settings.max_zip_files,
            max_total_uncompressed=self._settings.max_zip_total_uncompressed,
            max_ratio=self._settings.max_zip_ratio,
            max_member_bytes=self._settings.max_file_bytes,
        )

        lock_a, lock_b = sorted([zip_abs, dst_dir], key=lambda p: str(p))
        with self._locks.lock_for_path(lock_a), self._locks.lock_for_path(lock_b):
            if not zip_abs.exists():
                raise RuntimeError("ZIP missing on disk")

            with zipfile.ZipFile(zip_abs, "r") as zf:
                infos = validate_zip_for_extract(zf, limits)
                dst_dir.mkdir(parents=True, exist_ok=True)

                for info in infos:
                    with zf.open(info, "r") as zf_member:
                        data = zf_member.read(self._settings.max_file_bytes + 1)
                    _ensure_within_limit(data, max_bytes=self._settings.max_file_bytes, what="ZIP member")

                    member_rel = normalize_rel_path(info.filename).as_posix()
                    member_dest = sb.resolve_user_path(f"{normalize_rel_path(dst_dir_rel).as_posix()}/{member_rel}")
                    member_dest.parent.mkdir(parents=True, exist_ok=True)
                    self._atomic_write_bytes(member_dest, data)

                    kind = _detect_kind(member_rel, explicit_kind=None)
                    self._files_repo.upsert_file(
                        owner_id=session.user_id,
                        rel_path=f"{normalize_rel_path(dst_dir_rel).as_posix()}/{normalize_rel_path(member_rel).as_posix()}",
                        kind=kind,
                        size_bytes=len(data),
                    )

        self._activity_repo.log(
            session.user_id,
            "zip_extract",
            json.dumps({"zip": rec.rel_path, "dst_dir": normalize_rel_path(dst_dir_rel).as_posix()}, ensure_ascii=False),
        )

    @traced()
    def zip_create(self, session: Session, zip_rel: str, sources: list[str]) -> None:
        if not sources:
            raise RuntimeError("Provide at least one source file")
        kind = _detect_kind(zip_rel, explicit_kind=None)
        if kind != "zip":
            raise RuntimeError("Destination must have .zip extension")

        sb = self._sandbox(session)
        zip_abs = sb.resolve_user_path(zip_rel)

        source_abs_paths: list[Path] = []
        source_recs: list[tuple[str, str]] = []
        for s in sources:
            rec = self._files_repo.get_file(session.user_id, s)
            if rec is None:
                raise RuntimeError(f"Source not found or not authorized: {s}")
            if rec.kind == "zip":
                raise RuntimeError("Nesting ZIP sources is not allowed")
            abs_path = sb.resolve_user_path(rec.rel_path)
            source_abs_paths.append(abs_path)
            source_recs.append((rec.rel_path, rec.kind))

        lock_paths = sorted([zip_abs, *source_abs_paths], key=lambda p: str(p))
        locks = [self._locks.lock_for_path(p) for p in lock_paths]

        with ExitStack() as stack:
            for lk in locks:
                stack.enter_context(lk)

            zip_abs.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(zip_abs.parent))
            os.close(fd)
            try:
                with zipfile.ZipFile(tmp_name, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    total = 0
                    for rel_src, _k in source_recs:
                        src_abs = sb.resolve_user_path(rel_src)
                        data = src_abs.read_bytes()
                        _ensure_within_limit(data, max_bytes=self._settings.max_file_bytes, what="Source file")
                        total += len(data)
                        if total > self._settings.max_zip_total_uncompressed:
                            raise SecurityError("ZIP total uncompressed size exceeds limit")
                        zf.writestr(rel_src, data)

                os.replace(tmp_name, zip_abs)
            finally:
                try:
                    if os.path.exists(tmp_name):
                        os.remove(tmp_name)
                except OSError:
                    pass

        size_bytes = int(zip_abs.stat().st_size) if zip_abs.exists() else 0
        if size_bytes > self._settings.max_file_bytes:
            raise SecurityError("ZIP exceeds max allowed size")

        self._files_repo.upsert_file(
            owner_id=session.user_id,
            rel_path=normalize_rel_path(zip_rel).as_posix(),
            kind="zip",
            size_bytes=size_bytes,
        )
        self._activity_repo.log(
            session.user_id,
            "zip_create",
            json.dumps({"zip": normalize_rel_path(zip_rel).as_posix(), "sources": [s for s, _ in source_recs]}, ensure_ascii=False),
        )

