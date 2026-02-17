from __future__ import annotations

import os
from dataclasses import dataclass


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"Invalid integer for {name!r}: {raw!r}") from exc
    if value < 0:
        raise RuntimeError(f"{name} must be >= 0")
    return value


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name, default).strip()
    if not value:
        raise RuntimeError(f"{name} must not be empty")
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    root_dir: str
    db_path: str

    max_file_bytes: int
    max_zip_files: int
    max_zip_total_uncompressed: int
    max_zip_ratio: int
    max_json_depth: int


def load_settings() -> Settings:
    return Settings(
        root_dir=_env_str("SFM_ROOT_DIR", "data/storage"),
        db_path=_env_str("SFM_DB_PATH", "data/db.sqlite3"),
        max_file_bytes=_env_int("SFM_MAX_FILE_BYTES", 1 * 1024 * 1024),
        max_zip_files=_env_int("SFM_MAX_ZIP_FILES", 200),
        max_zip_total_uncompressed=_env_int("SFM_MAX_ZIP_TOTAL_UNCOMPRESSED", 10 * 1024 * 1024),
        max_zip_ratio=_env_int("SFM_MAX_ZIP_RATIO", 100),
        max_json_depth=_env_int("SFM_MAX_JSON_DEPTH", 50),
    )

