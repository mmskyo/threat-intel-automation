"""샌드박스 리포트(JSON) 수집·정규화 — ANY.RUN 기준 (Phase 4 — 구현 완료).

검체를 직접 실행하지 않고, 이미 생성된 ANY.RUN behavior 리포트를 읽어
우리 파이프라인 표준 형태(processes/network/files)로 번역한다.

ANY.RUN 리포트는 중첩 구조가 깊고 버전에 따라 키가 조금씩 다르므로,
키 변형을 허용(_first)하고 없는 필드는 안전하게 건너뛴다.
다른 샌드박스(CAPE 등)를 추가하려면 normalize_* 함수를 하나 더 만들어 분기하면 된다.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def ingest(report_path: str | Path) -> dict:
    raw = json.loads(Path(report_path).read_text(encoding="utf-8"))
    return normalize_anyrun(raw)


def normalize_anyrun(raw: dict) -> dict:
    """ANY.RUN 원시 리포트 → 표준 동적 분석 결과."""
    # ANY.RUN 은 본문을 "analysis" 아래 두는 경우가 많다. 둘 다 허용.
    report = raw.get("analysis", raw)

    return {
        "source": "anyrun",
        "sandbox_verdict": _verdict(report),
        "processes": _processes(report),
        "network": _network(report),
        "files": _files(report),
    }


def _verdict(report: dict) -> str | None:
    scores = report.get("scores", {}) or {}
    verdict = scores.get("verdict", {}) or {}
    return _first(verdict, "threatLevelText", "threat_level_text") or report.get("verdict")


def _processes(report: dict) -> list[dict]:
    out = []
    for p in report.get("processes", []) or []:
        if not isinstance(p, dict):
            continue
        out.append({
            "pid": _first(p, "pid", "process_id"),
            "name": _first(p, "process_name", "name", "image", "fileName"),
            "command_line": _first(p, "command_line", "commandLine", "cmd"),
            "parent_pid": _first(p, "parent_pid", "ppid", "parentId"),
        })
    return out


def _network(report: dict) -> dict:
    net = report.get("network", {}) or {}
    ips, domains, urls = set(), set(), set()

    for c in net.get("connections", []) or []:
        ip = _first(c, "ip", "dst_ip", "destination")
        if ip:
            ips.add(ip)
    for d in net.get("dns", []) or []:
        dom = _first(d, "domain", "name", "query")
        if dom:
            domains.add(dom)
        for ip in d.get("ips", []) or []:
            ips.add(ip)
    for h in net.get("http", []) or []:
        url = _first(h, "url", "uri")
        if url:
            urls.add(url)

    return {"ips": sorted(ips), "domains": sorted(domains), "urls": sorted(urls)}


def _files(report: dict) -> list[str]:
    out: list[str] = []
    # 드롭/수정된 파일은 버전에 따라 위치가 다름
    modified = report.get("modified", {}) or {}
    for f in (modified.get("files", []) or []) + (report.get("dropped", []) or []):
        if isinstance(f, dict):
            name = _first(f, "path", "filename", "name")
            if name:
                out.append(name)
        elif isinstance(f, str):
            out.append(f)
    return out


def _first(d: dict, *keys: str) -> Any:
    """여러 후보 키 중 처음으로 값이 있는 것을 반환 (스키마 변형 흡수)."""
    for k in keys:
        v = d.get(k)
        if v not in (None, "", []):
            return v
    return None
