"""VirusTotal 조회 (Phase 2 — 뼈대).

해시를 VT v3 API에 조회해 탐지 벤더 수/라벨을 가져옵니다.
무료 키는 분당 4회 제한이 있으니 유의.

TODO: 응답 파싱을 필요에 맞게 다듬고, 도메인/IP 조회 함수 추가.
"""
from __future__ import annotations

import os

import requests

_BASE = "https://www.virustotal.com/api/v3"


def lookup_hash(sha256: str, api_key: str | None = None) -> dict:
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return {"error": "VIRUSTOTAL_API_KEY 미설정", "skipped": True}

    resp = requests.get(
        f"{_BASE}/files/{sha256}",
        headers={"x-apikey": api_key},
        timeout=30,
    )
    if resp.status_code == 404:
        return {"found": False}
    if resp.status_code != 200:
        return {"error": f"HTTP {resp.status_code}"}

    stats = resp.json()["data"]["attributes"].get("last_analysis_stats", {})
    return {
        "found": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
    }
