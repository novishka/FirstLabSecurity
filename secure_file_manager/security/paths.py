from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class SecurityError(RuntimeError):
    pass


def normalize_rel_path(user_input: str) -> PurePosixPath:
    if "\x00" in user_input:
        raise SecurityError("NUL byte in path is not allowed")

    raw = user_input.strip().replace("\\", "/")
    if raw == "":
        raise SecurityError("Empty path is not allowed")

    if raw.startswith("/"):
        raise SecurityError("Absolute paths are not allowed")
    if ":" in raw.split("/")[0]:
        raise SecurityError("Drive-letter paths are not allowed")

    p = PurePosixPath(raw)
    if p.is_absolute():
        raise SecurityError("Absolute paths are not allowed")

    for part in p.parts:
        if part in (".", ""):
            continue
        if part == "..":
            raise SecurityError("Path traversal ('..') is not allowed")

    return p


def _contains_symlink(path: Path, stop_at: Path) -> bool:
    try:
        rel = path.relative_to(stop_at)
    except ValueError:
        return True

    current = stop_at
    for part in rel.parts:
        current = current / part
        if current.exists() and current.is_symlink():
            return True
    return False


def safe_join(root_dir: Path, rel_path: PurePosixPath) -> Path:
    candidate = root_dir
    for part in rel_path.parts:
        candidate = candidate / part

    root_dir.mkdir(parents=True, exist_ok=True)

    if _contains_symlink(candidate, root_dir):
        raise SecurityError("Symlinks in path are not allowed")

    try:
        resolved_root = root_dir.resolve(strict=True)
    except FileNotFoundError:
        resolved_root = root_dir.resolve(strict=False)

    resolved_candidate = candidate.resolve(strict=False)

    try:
        resolved_candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise SecurityError("Path escapes the sandbox root") from exc

    return resolved_candidate


@dataclass(frozen=True, slots=True)
class UserSandbox:
    root_dir: Path
    user_id: int

    @property
    def user_root(self) -> Path:
        return self.root_dir / f"u{self.user_id}"

    def resolve_user_path(self, user_rel_path: str) -> Path:
        rel = normalize_rel_path(user_rel_path)
        return safe_join(self.user_root, rel)

    def ensure_user_root(self) -> None:
        self.user_root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.user_root, 0o700)
        except OSError:
            pass

