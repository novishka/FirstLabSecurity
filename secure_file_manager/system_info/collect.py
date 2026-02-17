from __future__ import annotations

import os
import platform
import shutil
from dataclasses import dataclass
from typing import Any


def _human_bytes(n: int) -> str:
    value = float(n)
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"]:
        if value < 1024.0:
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} PiB"


@dataclass(frozen=True, slots=True)
class MemoryInfo:
    total_bytes: int
    available_bytes: int | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "total_bytes": self.total_bytes,
            "available_bytes": self.available_bytes,
            "total_h": _human_bytes(self.total_bytes),
            "available_h": _human_bytes(self.available_bytes) if self.available_bytes is not None else None,
        }


@dataclass(frozen=True, slots=True)
class DiskInfo:
    mount: str
    device: str | None
    fs_type: str | None
    kind: str
    total_bytes: int
    used_bytes: int
    free_bytes: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "mount": self.mount,
            "device": self.device,
            "fs_type": self.fs_type,
            "kind": self.kind,
            "total_bytes": self.total_bytes,
            "used_bytes": self.used_bytes,
            "free_bytes": self.free_bytes,
            "total_h": _human_bytes(self.total_bytes),
            "used_h": _human_bytes(self.used_bytes),
            "free_h": _human_bytes(self.free_bytes),
        }


def get_memory_info() -> MemoryInfo:
    if os.name == "nt":
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            raise RuntimeError("GlobalMemoryStatusEx failed")
        return MemoryInfo(total_bytes=int(stat.ullTotalPhys), available_bytes=int(stat.ullAvailPhys))

    if os.path.exists("/proc/meminfo"):
        total = None
        avail = None
        with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total = int(line.split()[1]) * 1024
                elif line.startswith("MemAvailable:"):
                    avail = int(line.split()[1]) * 1024
        if total is not None:
            return MemoryInfo(total_bytes=total, available_bytes=avail)

    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        phys_pages = os.sysconf("SC_PHYS_PAGES")
        total_b = int(page_size) * int(phys_pages)
        return MemoryInfo(total_bytes=total_b, available_bytes=None)
    except Exception:
        return MemoryInfo(total_bytes=0, available_bytes=None)


def _windows_list_disks() -> list[DiskInfo]:
    import ctypes

    DRIVE_UNKNOWN = 0
    DRIVE_NO_ROOT_DIR = 1
    DRIVE_REMOVABLE = 2
    DRIVE_FIXED = 3
    DRIVE_REMOTE = 4
    DRIVE_CDROM = 5
    DRIVE_RAMDISK = 6

    mask = ctypes.windll.kernel32.GetLogicalDrives()
    disks: list[DiskInfo] = []

    for i in range(26):
        if not (mask & (1 << i)):
            continue
        letter = chr(ord("A") + i)
        root = f"{letter}:\\"
        dtype = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))
        if dtype in (DRIVE_REMOTE, DRIVE_CDROM, DRIVE_NO_ROOT_DIR, DRIVE_UNKNOWN, DRIVE_RAMDISK):
            continue
        kind = "fixed" if dtype == DRIVE_FIXED else "removable" if dtype == DRIVE_REMOVABLE else "unknown"

        try:
            usage = shutil.disk_usage(root)
        except OSError:
            continue

        disks.append(
            DiskInfo(
                mount=root,
                device=None,
                fs_type=None,
                kind=kind,
                total_bytes=int(usage.total),
                used_bytes=int(usage.used),
                free_bytes=int(usage.free),
            )
        )

    return disks


def _linux_list_disks() -> list[DiskInfo]:
    ignored_fs = {
        "proc",
        "sysfs",
        "tmpfs",
        "devtmpfs",
        "devpts",
        "cgroup",
        "cgroup2",
        "overlay",
        "squashfs",
        "nsfs",
        "rpc_pipefs",
        "tracefs",
        "securityfs",
        "pstore",
        "autofs",
        "fusectl",
        "mqueue",
        "hugetlbfs",
        "bpf",
    }

    mounts: list[tuple[str, str, str]] = []
    if os.path.exists("/proc/mounts"):
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                device, mount, fs_type = parts[0], parts[1], parts[2]
                if fs_type in ignored_fs:
                    continue
                if not mount.startswith("/"):
                    continue
                mounts.append((device, mount, fs_type))

    seen: set[str] = set()
    disks: list[DiskInfo] = []
    for device, mount, fs_type in mounts:
        if mount in seen:
            continue
        seen.add(mount)
        try:
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        disks.append(
            DiskInfo(
                mount=mount,
                device=device,
                fs_type=fs_type,
                kind="fixed",
                total_bytes=int(usage.total),
                used_bytes=int(usage.used),
                free_bytes=int(usage.free),
            )
        )
    if not disks:
        usage = shutil.disk_usage("/")
        disks.append(
            DiskInfo(
                mount="/",
                device=None,
                fs_type=None,
                kind="fixed",
                total_bytes=int(usage.total),
                used_bytes=int(usage.used),
                free_bytes=int(usage.free),
            )
        )
    return disks


def list_local_disks() -> list[DiskInfo]:
    if os.name == "nt":
        return _windows_list_disks()
    if os.path.exists("/proc/mounts"):
        return _linux_list_disks()
    usage = shutil.disk_usage("/")
    return [
        DiskInfo(
            mount="/",
            device=None,
            fs_type=None,
            kind="fixed",
            total_bytes=int(usage.total),
            used_bytes=int(usage.used),
            free_bytes=int(usage.free),
        )
    ]


def platform_summary() -> dict[str, str]:
    return {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "python": platform.python_version(),
    }

