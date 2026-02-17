from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from defusedxml import ElementTree as DefusedET

from secure_file_manager.security.paths import SecurityError


def _check_json_depth(obj: Any, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise SecurityError("JSON is too deeply nested")
        if isinstance(current, dict):
            for v in current.values():
                stack.append((v, depth + 1))
        elif isinstance(current, list):
            for v in current:
                stack.append((v, depth + 1))


def safe_json_loads(data: str, *, max_bytes: int, max_depth: int) -> Any:
    encoded = data.encode("utf-8", errors="strict")
    if len(encoded) > max_bytes:
        raise SecurityError("JSON exceeds max allowed size")
    obj = json.loads(data)
    _check_json_depth(obj, max_depth=max_depth)
    return obj


def safe_json_dumps(obj: Any, *, max_bytes: int) -> str:
    out = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    if len(out.encode("utf-8")) > max_bytes:
        raise SecurityError("JSON exceeds max allowed size")
    return out


@dataclass(frozen=True, slots=True)
class SafeXmlDocument:
    root_tag: str


def safe_xml_parse(xml_text: str, *, max_bytes: int) -> SafeXmlDocument:
    encoded = xml_text.encode("utf-8", errors="strict")
    if len(encoded) > max_bytes:
        raise SecurityError("XML exceeds max allowed size")

    root = DefusedET.fromstring(xml_text)
    return SafeXmlDocument(root_tag=root.tag)

