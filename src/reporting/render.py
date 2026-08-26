"""Markdown 리포트 렌더링 (Phase 5 — 뼈대)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path


def render_markdown(context: dict) -> str:
    inp = context.get("input", {})
    static = context.get("static", {})
    ai = context.get("ai", {})
    intel = context.get("intel", {})

    lines = [
        f"# 악성코드 분석 리포트",
        "",
        f"- 생성: {datetime.now(timezone.utc).isoformat()}",
        f"- 파일: `{inp.get('path', '?')}`",
        f"- SHA256: `{inp.get('sha256', '?')}`",
        "",
        "## AI 판단",
        f"- 판정: **{ai.get('verdict', 'N/A')}** (신뢰도: {ai.get('confidence', 'N/A')})",
        "",
        ai.get("summary", "_AI 분석 미실행_"),
        "",
        "## 위협 인텔",
        f"```json\n{intel}\n```",
        "",
        "## 정적 분석 요약",
        f"- PE 여부: {static.get('pe', {}).get('is_pe', '?')}",
        f"- YARA 매칭: {[m.get('rule') for m in static.get('yara', []) if 'rule' in m]}",
        "",
    ]
    return "\n".join(lines)


def save(context: dict, out_dir: str | Path = "reports") -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(exist_ok=True)
    name = context.get("input", {}).get("sha256", "report")[:16]
    path = out_dir / f"{name}.md"
    path.write_text(render_markdown(context), encoding="utf-8")
    return path
