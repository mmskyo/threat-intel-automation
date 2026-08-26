"""YARA 룰 매칭 (Phase 1 — 구현 완료).

config/yara_rules/ 의 모든 .yar 파일을 컴파일해 검체에 매칭.
"""
from __future__ import annotations

from pathlib import Path

try:
    import yara
except ImportError:
    yara = None

_RULES_DIR = Path(__file__).resolve().parents[2] / "config" / "yara_rules"


def scan(path: str | Path) -> list[dict]:
    if yara is None:
        return [{"error": "yara-python 미설치"}]
    rule_files = {p.stem: str(p) for p in _RULES_DIR.glob("*.yar")}
    if not rule_files:
        return []
    try:
        rules = yara.compile(filepaths=rule_files)
        matches = rules.match(str(path))
    except Exception as e:
        return [{"error": f"YARA 오류: {e}"}]
    return [
        {"rule": m.rule, "tags": m.tags, "meta": m.meta}
        for m in matches
    ]
