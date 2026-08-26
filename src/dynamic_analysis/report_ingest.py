"""샌드박스 리포트(JSON) 수집·정규화 (Phase 4 — 안전한 기본 경로).

검체를 직접 실행하지 않고, 이미 만들어진 샌드박스 behavior 리포트를 읽어
표준 형태(processes/network/files)로 정규화합니다.

TODO: 실제 샌드박스별 JSON 스키마에 맞춰 매핑 로직 채우기.
      (지금은 공통 필드만 얕게 추출하는 뼈대)
"""
from __future__ import annotations

import json
from pathlib import Path


def ingest(report_path: str | Path) -> dict:
    raw = json.loads(Path(report_path).read_text(encoding="utf-8"))
    return normalize(raw)


def normalize(raw: dict) -> dict:
    """샌드박스 원시 JSON → 표준 동적 분석 결과.

    실제 샌드박스마다 키 구조가 다르므로, 사용하는 샌드박스에 맞게 확장하세요.
    """
    # TODO: raw 구조에 맞춰 실제 매핑 구현
    return {
        "processes": raw.get("processes", []),
        "network": raw.get("network", {}),
        "files": raw.get("dropped", []),
        "_note": "샘플 뼈대 — 사용하는 샌드박스 스키마에 맞게 normalize() 확장 필요",
    }
