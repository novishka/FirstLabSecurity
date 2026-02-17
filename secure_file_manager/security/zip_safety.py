from __future__ import annotations

import stat
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath

from secure_file_manager.security.paths import SecurityError, normalize_rel_path


@dataclass(frozen=True, slots=True)
class ZipSafetyLimits:
    max_files: int
    max_total_uncompressed: int
    max_ratio: int  # uncompressed/compressed
    max_member_bytes: int


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_IFMT(mode) == stat.S_IFLNK


def _member_relpath(member_name: str) -> PurePosixPath:
    return normalize_rel_path(member_name)


def validate_zip_for_extract(zf: zipfile.ZipFile, limits: ZipSafetyLimits) -> list[zipfile.ZipInfo]:
    infos = [i for i in zf.infolist() if not i.is_dir()]
    if len(infos) > limits.max_files:
        raise SecurityError("ZIP has too many files (possible ZIP bomb)")

    total_uncompressed = 0
    for info in infos:
        if _is_symlink(info):
            raise SecurityError("ZIP contains symlinks, which are not allowed")

        rel = _member_relpath(info.filename)
        if rel.as_posix().strip() == "":
            raise SecurityError("Invalid ZIP member path")

        file_size = int(info.file_size)
        comp_size = int(info.compress_size)

        if file_size < 0 or comp_size < 0:
            raise SecurityError("Invalid ZIP sizes")
        if file_size > limits.max_member_bytes:
            raise SecurityError("ZIP contains a file exceeding max size limit")

        total_uncompressed += file_size
        if total_uncompressed > limits.max_total_uncompressed:
            raise SecurityError("ZIP total uncompressed size exceeds limit (possible ZIP bomb)")

        if file_size > 0:
            denom = comp_size if comp_size > 0 else 1
            ratio = file_size / denom
            if ratio > limits.max_ratio:
                raise SecurityError("ZIP compression ratio exceeds limit (possible ZIP bomb)")

    return infos

