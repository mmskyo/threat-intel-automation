"""Markdown 리포트 렌더링 (Phase 5 — 구현 완료)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ..static_analysis.strings_extractor import defang


# 규칙 기반 위험도 ↔ AI 판정이 강하게 엇갈리는 조합 (분석가 확인 필요)
_HIGH_RISK = {"high", "medium"}
_BENIGN_VERDICT = {"likely_benign", "benign"}
_MAL_VERDICT = {"malicious", "suspicious"}


def _verdict_mismatch(risk: str | None, verdict: str | None) -> bool:
    if not risk or not verdict:
        return False
    # 규칙은 위험하다는데 AI는 양성 / 규칙은 최소인데 AI는 악성
    if risk in _HIGH_RISK and verdict in _BENIGN_VERDICT:
        return True
    if risk == "minimal" and verdict in _MAL_VERDICT:
        return True
    return False


def render_markdown(context: dict) -> str:
    inp = context.get("input", {})
    static = context.get("static", {})
    pe = static.get("pe", {}) or {}
    iocs = context.get("iocs", {})
    intel = context.get("intel", {})
    heur = context.get("heuristics", {})
    ai = context.get("ai", {})
    dynamic = context.get("dynamic")

    L: list[str] = []
    add = L.append

    # --- 헤더 ---
    add("# 악성코드 분석 리포트")
    add("")
    add(f"- 생성: {datetime.now(timezone.utc).isoformat()}")
    add(f"- 파일: `{inp.get('path', '?')}`")
    add(f"- SHA256: `{inp.get('sha256', '?')}`")
    add(f"- 크기: {static.get('hashes', {}).get('size', '?')} bytes")
    add("")

    # --- 종합 판정 ---
    add("## 종합 판정")
    add(f"- 규칙 기반 위험도: **{heur.get('risk', 'N/A')}** (점수 {heur.get('score', '?')})")
    if ai and not ai.get("skipped"):
        add(f"- AI 판정: **{ai.get('verdict', 'N/A')}** (신뢰도: {ai.get('confidence', 'N/A')})")
        mismatch = _verdict_mismatch(heur.get("risk"), ai.get("verdict"))
        if mismatch:
            add(f"- ⚠️ **규칙 기반과 AI 판정 불일치** — 분석가 확인 필요")
    else:
        add(f"- AI 판정: _미실행 ({ai.get('reason', '키/설정 확인')})_")
    for w in ai.get("warnings", []) or []:
        add(f"- ⚠️ {w}")
    add("")

    # --- 규칙 기반 근거 ---
    add("## 규칙 기반 근거")
    for r in heur.get("reasons", []) or ["_특이 신호 없음_"]:
        add(f"- {r}")
    add("")

    # --- AI 분석 ---
    if ai and not ai.get("skipped"):
        add("## AI 분석")
        add(ai.get("summary", "_요약 없음_"))
        add("")
        if ai.get("mitre_attack"):
            add("### MITRE ATT&CK 매핑")
            add("> status: valid=검증됨 / unverified=형식OK·목록외 / invalid=환각의심")
            for t in ai["mitre_attack"]:
                status = t.get("status", "?")
                mark = {"valid": "✅", "unverified": "❓", "invalid": "❌"}.get(status, "")
                add(f"- {mark} **{t.get('id')}** {t.get('name')} — {t.get('why')}")
            add("")
        if ai.get("recommended_actions"):
            add("### 권고 대응")
            for a in ai["recommended_actions"]:
                add(f"- {a}")
            add("")

    # --- 위협 인텔 ---
    add("## 위협 인텔 (VirusTotal)")
    vt = intel.get("virustotal", {})
    if vt.get("skipped"):
        add(f"- _조회 안 함: {vt.get('error', '키 미설정')}_")
    elif vt.get("found"):
        add(f"- 악성: {vt.get('malicious')} / 의심: {vt.get('suspicious')} / "
            f"정상: {vt.get('harmless')} / 미탐지: {vt.get('undetected')}")
    else:
        add("- VT에 기록 없음(신종/미제출 가능)" if vt else "- _데이터 없음_")
    add("")

    # --- IOC (디팽잉하여 출력) ---
    add("## IOC")
    add("> 실수 클릭 방지를 위해 디팽잉(hxxp, [.]) 처리됨")
    for kind in ("urls", "domains", "ips", "hashes"):
        vals = iocs.get(kind, [])
        if vals:
            shown = [defang(v) for v in vals[:20]]
            add(f"- **{kind}**: {', '.join(shown)}" + (" …" if len(vals) > 20 else ""))
    add("")

    # --- 정적 분석 상세 ---
    add("## 정적 분석 상세")
    add(f"- PE 여부: {pe.get('is_pe', '?')}")
    if pe.get("is_pe"):
        add(f"- imphash: `{pe.get('imphash') or 'N/A'}`")
        add(f"- 임포트 수: {pe.get('import_count')}")
        add(f"- 섹션: {[s.get('name') for s in pe.get('sections', [])]}")
    yara_hits = [m.get("rule") for m in static.get("yara", []) if m.get("rule")]
    add(f"- YARA 매칭: {yara_hits or '없음'}")
    add("")

    # --- 동적 분석 ---
    if dynamic:
        net = dynamic.get("network", {})
        add("## 동적 분석 (샌드박스)")
        add(f"- 소스: {dynamic.get('source', '?')}")
        add(f"- 샌드박스 판정: **{dynamic.get('sandbox_verdict') or 'N/A'}**")
        add(f"- 프로세스: {len(dynamic.get('processes', []))}건")
        add(f"- 네트워크: IP {len(net.get('ips', []))} / 도메인 "
            f"{len(net.get('domains', []))} / URL {len(net.get('urls', []))}")
        add(f"- 드롭/수정 파일: {len(dynamic.get('files', []))}건")
        add("")

    return "\n".join(L)


def save(context: dict, out_dir: str | Path = "reports") -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(exist_ok=True)
    name = context.get("input", {}).get("sha256", "report")[:16]
    path = out_dir / f"{name}.md"
    path.write_text(render_markdown(context), encoding="utf-8")
    return path
