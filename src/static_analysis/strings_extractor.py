"""문자열 추출 + 의심 지표(IOC 후보) (Phase 1 — 구현 완료).

ASCII 와 UTF-16LE(와이드) 문자열을 모두 추출한다.
Windows 악성코드는 URL/레지스트리 키/명령을 와이드 문자열로 담는 경우가 많아
ASCII 만 보면 핵심 지표를 통째로 놓친다.
"""
from __future__ import annotations

import re
from pathlib import Path

# 최소 길이 이상의 출력 가능한 ASCII 시퀀스
_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
# UTF-16LE: (출력가능 ASCII 바이트 + 0x00) 반복
_WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")

# 도메인으로 오인되는 파일 확장자 (예: cmd.exe → 마지막 라벨 exe)
_FILE_EXTS = {
    "exe", "dll", "sys", "bin", "dat", "tmp", "log", "txt", "ini", "cfg",
    "bat", "cmd", "ps1", "vbs", "js", "scr", "com", "dmp", "db", "json",
    "xml", "html", "htm", "png", "jpg", "jpeg", "gif", "ico", "lnk", "pdb",
    "cpp", "obj", "res", "manifest", "config",
}
# 순수 노이즈로 흔히 박히는 정상 도메인 (스키마/표준 등)
_BENIGN_DOMAINS = {
    "schemas.microsoft.com", "www.w3.org", "schemas.xmlsoap.org",
    "www.microsoft.com", "go.microsoft.com", "crl.microsoft.com",
}


def extract_strings(path: str | Path, min_len: int = 4, limit: int = 4000) -> list[str]:
    data = Path(path).read_bytes()
    ascii_s = [m.group().decode("ascii", "ignore") for m in _ASCII_RE.finditer(data)]
    wide_s = [m.group().decode("utf-16-le", "ignore") for m in _WIDE_RE.finditer(data)]
    # 중복 제거하되 순서 유지
    seen: set[str] = set()
    out: list[str] = []
    for s in ascii_s + wide_s:
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out[:limit]


def extract_iocs(strings: list[str]) -> dict[str, list[str]]:
    """문자열에서 URL/IP/도메인 후보 추출 + 오탐 필터.

    정규식 기반이라 오탐이 있을 수 있어, 파일 확장자·정상 도메인을 걸러낸다.
    최종 판단은 이후 위협 인텔/AI 단계에서 교차검증된다.
    """
    blob = "\n".join(strings)
    urls = _URL_RE.findall(blob)
    ips = [ip for ip in _IP_RE.findall(blob) if _valid_ip(ip)]
    domains = [
        d for d in _DOMAIN_RE.findall(blob)
        if _looks_like_domain(d) and not _IP_RE.fullmatch(d)
    ]
    return {
        "urls": sorted(set(urls)),
        "ips": sorted(set(ips)),
        "domains": sorted(set(domains)),
    }


def defang(ioc: str) -> str:
    """리포트 출력용 디팽잉: 실수 클릭 방지 (업계 표준)."""
    return (
        ioc.replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace(".", "[.]")
        .replace("@", "[at]")
    )


def _valid_ip(ip: str) -> bool:
    return all(0 <= int(o) <= 255 for o in ip.split("."))


def _looks_like_domain(d: str) -> bool:
    last_label = d.rsplit(".", 1)[-1].lower()
    if last_label in _FILE_EXTS:
        return False
    if d.lower() in _BENIGN_DOMAINS:
        return False
    return True
