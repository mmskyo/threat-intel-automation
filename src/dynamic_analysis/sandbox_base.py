"""동적 분석 추상 인터페이스 (Phase 4).

직접 실행(Cuckoo/CAPE/온라인 API)을 나중에 붙일 수 있도록 인터페이스만 정의.
초보 단계에서는 실제 구현 대신 report_ingest.py(이미 만들어진 샌드박스 JSON 수집)를 사용.
"""
from __future__ import annotations

from abc import ABC, abstractmethod


class SandboxBackend(ABC):
    """샌드박스 백엔드 계약. 향후 CuckooBackend, AnyRunBackend 등이 구현."""

    @abstractmethod
    def submit(self, sample_path: str) -> str:
        """검체 제출 → 분석 작업 ID 반환. (격리 환경 필수!)"""
        raise NotImplementedError

    @abstractmethod
    def fetch_report(self, task_id: str) -> dict:
        """완료된 분석의 원시 리포트(JSON) 반환."""
        raise NotImplementedError
