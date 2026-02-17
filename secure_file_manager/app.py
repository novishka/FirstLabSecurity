from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from secure_file_manager.core.settings import Settings, load_settings
from secure_file_manager.db.database import Database, init_db
from secure_file_manager.repositories.abstract import ActivityRepositoryAbstract, FilesRepositoryAbstract, UsersRepositoryAbstract
from secure_file_manager.repositories.repository import ActivityRepository, FilesRepository, UsersRepository
from secure_file_manager.security.locks import LockManager
from secure_file_manager.services.abstract import AuthServiceAbstract, FileServiceAbstract, SystemServiceAbstract
from secure_file_manager.services.service import AuthService, FileService
from secure_file_manager.services.system_service import SystemService


@dataclass(frozen=True, slots=True)
class App:
    settings: Settings
    auth_service: AuthServiceAbstract
    file_service: FileServiceAbstract
    system_service: SystemServiceAbstract
    activity_repo: ActivityRepositoryAbstract


def build_app() -> App:
    settings = load_settings()
    db = Database(settings.db_path)

    schema_path = str(Path(__file__).resolve().parents[1] / "schema.sql")
    init_db(db, schema_path)

    users_repo: UsersRepositoryAbstract = UsersRepository(db)
    files_repo: FilesRepositoryAbstract = FilesRepository(db)
    activity_repo: ActivityRepositoryAbstract = ActivityRepository(db)

    root = Path(settings.root_dir)
    locks_dir = root / ".locks"
    lock_manager = LockManager(locks_dir=locks_dir)

    auth_service: AuthServiceAbstract = AuthService(users_repo=users_repo, activity_repo=activity_repo)
    file_service: FileServiceAbstract = FileService(
        settings=settings,
        files_repo=files_repo,
        activity_repo=activity_repo,
        lock_manager=lock_manager,
    )

    system_service: SystemServiceAbstract = SystemService(activity_repo=activity_repo)

    return App(
        settings=settings,
        auth_service=auth_service,
        file_service=file_service,
        system_service=system_service,
        activity_repo=activity_repo,
    )

