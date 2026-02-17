from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from secure_file_manager.core.tracing import traced


@dataclass(frozen=True, slots=True)
class Session:
    user_id: int
    username: str


class AuthServiceAbstract(ABC):
    @abstractmethod
    @traced()
    def register(self, username: str, password: str) -> Session: ...

    @abstractmethod
    @traced()
    def login(self, username: str, password: str) -> Session: ...


class FileServiceAbstract(ABC):
    @abstractmethod
    @traced()
    def list_files(self, session: Session) -> list[tuple[str, str, int]]: ...

    @abstractmethod
    @traced()
    def read_text(self, session: Session, rel_path: str) -> str: ...

    @abstractmethod
    @traced()
    def write_text(self, session: Session, rel_path: str, content: str, kind: str) -> None: ...

    @abstractmethod
    @traced()
    def delete(self, session: Session, rel_path: str) -> None: ...

    @abstractmethod
    @traced()
    def copy(self, session: Session, src_rel: str, dst_rel: str) -> None: ...

    @abstractmethod
    @traced()
    def move(self, session: Session, src_rel: str, dst_rel: str) -> None: ...

    @abstractmethod
    @traced()
    def zip_list(self, session: Session, zip_rel: str) -> list[tuple[str, int, int]]: ...

    @abstractmethod
    @traced()
    def zip_extract(self, session: Session, zip_rel: str, dst_dir_rel: str) -> None: ...

    @abstractmethod
    @traced()
    def zip_create(self, session: Session, zip_rel: str, sources: list[str]) -> None: ...


class SystemServiceAbstract(ABC):
    @abstractmethod
    @traced()
    def get_system_report(self, session: Session) -> dict: ...

