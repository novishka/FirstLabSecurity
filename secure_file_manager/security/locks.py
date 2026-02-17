from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import portalocker


@dataclass(frozen=True, slots=True)
class LockManager:
    locks_dir: Path

    def __post_init__(self) -> None:
        self.locks_dir.mkdir(parents=True, exist_ok=True)

    def lock_for_path(self, absolute_path: Path) -> portalocker.Lock:
        h = hashlib.sha256(str(absolute_path).encode("utf-8")).hexdigest()
        lock_path = self.locks_dir / f"{h}.lock"
        return portalocker.Lock(str(lock_path), timeout=10)

