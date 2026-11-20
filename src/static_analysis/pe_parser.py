"""PE(Portable Executable) 구조 분석 (Phase 1 — 구현 완료).

PE가 아닌 파일(예: EICAR 텍스트)이면 {"is_pe": False}를 반환.
"""
from __future__ import annotations

from pathlib import Path

try:
    import pefile
except ImportError:  # requirements 미설치 시에도 파이프라인이 죽지 않게
    pefile = None


def parse_pe(path: str | Path) -> dict:
    if pefile is None:
        return {"is_pe": False, "error": "pefile 미설치 (pip install pefile)"}
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories()
    except Exception:
        return {"is_pe": False}

    imports: list[str] = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("ascii", "ignore")
        for imp in entry.imports:
            name = imp.name.decode("ascii", "ignore") if imp.name else f"ord:{imp.ordinal}"
            imports.append(f"{dll}!{name}")

    sections = [
        {
            "name": s.Name.decode("ascii", "ignore").rstrip("\x00"),
            "vsize": s.Misc_VirtualSize,
            "rsize": s.SizeOfRawData,
            "entropy": round(s.get_entropy(), 2),  # 높으면 패킹/암호화 의심
        }
        for s in pe.sections
    ]

    # imphash: 임포트 테이블 해시 — 변종/패밀리 클러스터링의 기본 지표
    try:
        imphash = pe.get_imphash() or None
    except Exception:
        imphash = None

    return {
        "is_pe": True,
        "machine": hex(pe.FILE_HEADER.Machine),
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "imphash": imphash,
        "sections": sections,
        "imports": imports[:300],
        "import_count": len(imports),
    }
