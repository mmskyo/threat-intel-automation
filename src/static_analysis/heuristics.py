"""규칙 기반 1차 위험도 판정 (Phase 1.5 — 구현 완료).

API 키/LLM 없이도 정적 분석 결과(+있으면 위협 인텔)만으로 예비 판정을 냅니다.
AI 판단이 없거나 실패했을 때의 폴백이자, AI 판단을 교차검증하는 근거가 됩니다.
"""
from __future__ import annotations

# 프로세스 인젝션 / 실행 / 다운로더 등에서 자주 보이는 의심 API
_SUSPICIOUS_IMPORTS = {
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess",
    "NtUnmapViewOfSection", "QueueUserAPC", "SetWindowsHookEx",
    "LoadLibraryA", "LoadLibraryW", "GetProcAddress",  # 동적 임포트 은닉
    "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW",
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenUrlA",
    "WSAStartup", "connect", "send", "recv",  # 네트워크
    "RegSetValueExA", "RegCreateKeyExA",  # 지속성
    "CryptEncrypt", "CryptDecrypt",  # 랜섬웨어/난독화
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent",  # 안티분석
}

_HIGH_ENTROPY = 7.0  # 이 이상이면 패킹/암호화 의심


def evaluate(context: dict) -> dict:
    """context(dict)를 읽어 점수·위험도·근거를 반환.

    점수는 절대적 진실이 아니라 '분석가가 먼저 볼 곳'을 가리키는 트리아지 신호.
    """
    static = context.get("static", {})
    pe = static.get("pe", {}) or {}
    iocs = context.get("iocs", {})
    intel = context.get("intel", {})
    dynamic = context.get("dynamic") or {}

    score = 0
    reasons: list[str] = []

    # 1) YARA 매칭 — 가장 강한 정적 신호
    yara_hits = [m.get("rule") for m in static.get("yara", []) if m.get("rule")]
    if yara_hits:
        score += 4
        reasons.append(f"YARA 룰 매칭: {yara_hits}")

    # 2) 고엔트로피 섹션 — 패킹/암호화 의심
    high_entropy = [
        s["name"] for s in pe.get("sections", []) if s.get("entropy", 0) >= _HIGH_ENTROPY
    ]
    if high_entropy:
        score += 2
        reasons.append(f"고엔트로피 섹션(패킹 의심): {high_entropy}")

    # 3) 의심 임포트
    found_imports = sorted({
        api for imp in pe.get("imports", [])
        for api in _SUSPICIOUS_IMPORTS
        if imp.endswith("!" + api)
    })
    if found_imports:
        score += min(len(found_imports), 4)  # 과도한 가중 방지
        reasons.append(f"의심 API 임포트: {found_imports}")

    # 4) 네트워크 IOC 존재
    net_iocs = (iocs.get("urls") or []) + (iocs.get("ips") or []) + (iocs.get("domains") or [])
    if net_iocs:
        score += 1
        reasons.append(f"네트워크 IOC {len(net_iocs)}건 (C2 가능성)")

    # 5) 위협 인텔(있으면) — VirusTotal 탐지 수.
    #    다수 벤더의 합의는 매우 강한 신호이므로 탐지 수에 따라 가중치를 올린다.
    vt = intel.get("virustotal", {})
    if vt.get("found") and vt.get("malicious", 0) > 0:
        mal = vt["malicious"]
        if mal >= 10:
            score += 7   # 단독으로도 high 도달
        elif mal >= 5:
            score += 5
        else:
            score += 3
        reasons.append(f"VirusTotal 악성 탐지 {mal}건")

    # 6) 동적 분석(샌드박스) 판정 — 실제 실행 관찰 결과라 강한 신호
    verdict = (dynamic.get("sandbox_verdict") or "").lower()
    if "malic" in verdict:
        score += 6
        reasons.append(f"샌드박스 판정: {dynamic['sandbox_verdict']}")
    elif "suspic" in verdict:
        score += 3
        reasons.append(f"샌드박스 판정: {dynamic['sandbox_verdict']}")

    return {
        "score": score,
        "risk": _score_to_risk(score),
        "reasons": reasons,
        "suspicious_imports": found_imports,
    }


def _score_to_risk(score: int) -> str:
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score >= 1:
        return "low"
    return "minimal"
