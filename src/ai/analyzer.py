"""LLM 기반 분석 (Phase 3 — 뼈대).

정형 분석 데이터(AnalysisContext)를 받아 위험도 판단·요약·MITRE 매핑을 생성.

TODO: 실제 Anthropic 호출 활성화 + JSON 파싱/검증(스키마 어긋나면 재시도) 추가.
"""
from __future__ import annotations

import json
import os

from . import prompts

try:
    import anthropic
except ImportError:
    anthropic = None

MODEL = "claude-sonnet-5"  # 비용/성능 균형. 필요 시 claude-opus-5 로.


def analyze(context: dict, api_key: str | None = None) -> dict:
    api_key = api_key or os.getenv("ANTHROPIC_API_KEY")
    if not api_key or anthropic is None:
        return {"skipped": True, "reason": "ANTHROPIC_API_KEY 미설정 또는 anthropic 미설치"}

    client = anthropic.Anthropic(api_key=api_key)
    prompt = prompts.ANALYSIS_TEMPLATE.format(
        context_json=json.dumps(context, ensure_ascii=False, indent=2)
    )

    msg = client.messages.create(
        model=MODEL,
        max_tokens=1500,
        system=prompts.SYSTEM,
        messages=[{"role": "user", "content": prompt}],
    )
    text = msg.content[0].text
    # TODO: 견고한 JSON 추출/검증 (모델이 앞뒤 설명을 붙일 수 있음)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw": text, "warning": "JSON 파싱 실패 — 프롬프트/파서 보강 필요"}
