from __future__ import annotations

import json

from secure_file_manager.core.tracing import traced
from secure_file_manager.repositories.abstract import ActivityRepositoryAbstract
from secure_file_manager.services.abstract import Session, SystemServiceAbstract
from secure_file_manager.system_info.collect import get_memory_info, list_local_disks, platform_summary


class SystemService(SystemServiceAbstract):
    def __init__(self, activity_repo: ActivityRepositoryAbstract) -> None:
        self._activity_repo = activity_repo

    @traced()
    def get_system_report(self, session: Session) -> dict:
        mem = get_memory_info()
        disks = list_local_disks()
        report = {
            "platform": platform_summary(),
            "memory": mem.as_dict(),
            "disks": [d.as_dict() for d in disks],
        }
        self._activity_repo.log(session.user_id, "system_report", json.dumps({"disks": len(disks)}, ensure_ascii=False))
        return report

