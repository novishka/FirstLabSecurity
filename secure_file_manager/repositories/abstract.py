from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from secure_file_manager.core.tracing import traced


@dataclass(frozen=True, slots=True)
class User:
    id: int
    username: str
    password_hash: str


@dataclass(frozen=True, slots=True)
class FileRecord:
    id: int
    owner_id: int
    rel_path: str
    kind: str
    size_bytes: int


class UsersRepositoryAbstract(ABC):
    @abstractmethod
    @traced()
    def create_user(self, username: str, password_hash: str) -> int: ...

    @abstractmethod
    @traced()
    def get_by_username(self, username: str) -> User | None: ...

    @abstractmethod
    @traced()
    def get_by_id(self, user_id: int) -> User | None: ...


class FilesRepositoryAbstract(ABC):
    @abstractmethod
    @traced()
    def upsert_file(self, owner_id: int, rel_path: str, kind: str, size_bytes: int) -> None: ...

    @abstractmethod
    @traced()
    def delete_file(self, owner_id: int, rel_path: str) -> None: ...

    @abstractmethod
    @traced()
    def get_file(self, owner_id: int, rel_path: str) -> FileRecord | None: ...

    @abstractmethod
    @traced()
    def list_files(self, owner_id: int) -> list[FileRecord]: ...

    @abstractmethod
    @traced()
    def rename_file(self, owner_id: int, old_rel: str, new_rel: str) -> None: ...


class ActivityRepositoryAbstract(ABC):
    @abstractmethod
    @traced()
    def log(self, user_id: int | None, action: str, details: str) -> None: ...

    @abstractmethod
    @traced()
    def tail(self, user_id: int, limit: int) -> list[tuple[str, str, str]]: ...

