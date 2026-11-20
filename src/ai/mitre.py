"""MITRE ATT&CK 기법 ID 검증 (환각 방지).

LLM은 존재하지 않는 기법 ID(예: 'T9999')를 그럴듯하게 지어낼 수 있다.
AI가 뱉은 매핑을 신뢰하기 전에 ID를 형식·존재 여부로 검증한다.

주의: 아래 KNOWN 은 악성코드 분석에서 자주 보이는 Enterprise 기법의 '큐레이션 부분집합'이다.
전체 목록은 아니므로, 형식은 맞지만 목록에 없는 ID는 'invalid'가 아니라 'unverified'로 분류한다.
(전체 검증이 필요하면 공식 ATT&CK STIX 데이터로 KNOWN 을 교체할 것.)
"""
from __future__ import annotations

import re

_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# 자주 쓰이는 Enterprise 기법 (베이스 ID)
KNOWN: set[str] = {
    "T1003", "T1005", "T1012", "T1016", "T1018", "T1021", "T1027", "T1033",
    "T1036", "T1041", "T1047", "T1053", "T1055", "T1056", "T1057", "T1059",
    "T1070", "T1071", "T1082", "T1083", "T1091", "T1095", "T1105", "T1112",
    "T1113", "T1119", "T1134", "T1140", "T1204", "T1218", "T1480", "T1486",
    "T1490", "T1497", "T1529", "T1543", "T1547", "T1548", "T1552", "T1562",
    "T1566", "T1569", "T1573", "T1620",
}


def classify(technique_id: str) -> str:
    """ID 를 'valid' / 'unverified' / 'invalid' 로 분류."""
    if not isinstance(technique_id, str) or not _ID_RE.match(technique_id.strip()):
        return "invalid"          # 형식부터 틀림 = 거의 확실히 환각
    base = technique_id.strip().split(".")[0]
    return "valid" if base in KNOWN else "unverified"


def verify_mappings(mappings: list) -> dict:
    """AI 의 mitre_attack 리스트를 검증해 상태를 주석으로 단다.

    반환: {"mappings": [...원본+status...], "fabricated": [형식 틀린 ID들]}
    """
    verified: list = []
    fabricated: list[str] = []
    for m in mappings or []:
        if not isinstance(m, dict):
            continue
        tid = str(m.get("id", ""))
        status = classify(tid)
        entry = dict(m)
        entry["status"] = status
        verified.append(entry)
        if status == "invalid":
            fabricated.append(tid)
    return {"mappings": verified, "fabricated": fabricated}
