"""단계 간 공통 데이터 계약.

모든 분석 단계는 하나의 AnalysisContext 를 받아 자기 몫을 채우고 반환합니다.
이렇게 하면 각 단계가 독립적이면서도 결과가 자연스럽게 누적됩니다.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class AnalysisContext:
    input: dict[str, Any] = field(default_factory=dict)
    static: dict[str, Any] = field(default_factory=dict)
    dynamic: dict[str, Any] | None = None
    iocs: dict[str, list] = field(
        default_factory=lambda: {"ips": [], "domains": [], "urls": [], "hashes": []}
    )
    intel: dict[str, Any] = field(default_factory=dict)
    heuristics: dict[str, Any] = field(default_factory=dict)
    ai: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def add_iocs(self, kind: str, values: list[str]) -> None:
        """중복 없이 IOC 누적."""
        bucket = self.iocs.setdefault(kind, [])
        for v in values:
            if v and v not in bucket:
                bucket.append(v)
