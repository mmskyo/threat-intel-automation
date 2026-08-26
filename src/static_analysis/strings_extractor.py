"""문자열 추출 + 의심 지표(IOC 후보) 정규식 (Phase 1 — 구현 완료)."""
from __future__ import annotations

import re
from pathlib import Path

# 최소 길이 이상의 출력 가능한 ASCII 시퀀스
_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")

_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")


def extract_strings(path: str | Path, min_len: int = 4, limit: int = 2000) -> list[str]:
    data = Path(path).read_bytes()
    found = [m.group().decode("ascii", "ignore") for m in _ASCII_RE.finditer(data)]
    return found[:limit]


def extract_iocs(strings: list[str]) -> dict[str, list[str]]:
    """추출한 문자열에서 URL/IP/도메인 후보를 뽑음.

    주의: 정규식 기반이라 오탐(예: 버전 문자열이 IP처럼 보임)이 있을 수 있음.
    실제 판단은 이후 위협 인텔/AI 단계에서 걸러짐.
    """
    blob = "\n".join(strings)
    urls = _URL_RE.findall(blob)
    ips = [ip for ip in _IP_RE.findall(blob) if _valid_ip(ip)]
    domains = [d for d in _DOMAIN_RE.findall(blob) if not _IP_RE.fullmatch(d)]
    return {
        "urls": sorted(set(urls)),
        "ips": sorted(set(ips)),
        "domains": sorted(set(domains)),
    }


def _valid_ip(ip: str) -> bool:
    return all(0 <= int(o) <= 255 for o in ip.split("."))
