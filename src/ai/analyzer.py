"""LLM 기반 분석 (Phase 3 — 구현 완료).

정형 분석 데이터(AnalysisContext)를 받아 위험도 판단·요약·MITRE 매핑을 생성.
LLM은 바이너리를 직접 다루지 않고, 도구가 뽑은 정형 데이터만 해석합니다.

신뢰성 장치:
- temperature=0 로 재현성 확보 (같은 입력 → 같은 판단)
- MITRE ATT&CK ID 를 검증해 환각(가짜 ID) 탐지
- 모든 호출을 감사 로그로 남겨 재현/추적 가능
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import mitre, prompts

try:
    import anthropic
except ImportError:
    anthropic = None

MODEL = "claude-sonnet-5"  # 비용/성능 균형. 필요 시 claude-opus-5 로.
TEMPERATURE = 0            # 분석 리포트는 재현성이 중요 → 0
MAX_TOKENS = 1500

_LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
logger = logging.getLogger(__name__)


def analyze(context: dict, api_key: str | None = None) -> dict:
    api_key = api_key or os.getenv("ANTHROPIC_API_KEY")
    if not api_key or anthropic is None:
        return {"skipped": True, "reason": "ANTHROPIC_API_KEY 미설정 또는 anthropic 미설치"}

    client = anthropic.Anthropic(api_key=api_key)
    prompt = prompts.ANALYSIS_TEMPLATE.format(
        context_json=json.dumps(context, ensure_ascii=False, indent=2)
    )

    try:
        msg = client.messages.create(
            model=MODEL,
            max_tokens=MAX_TOKENS,
            temperature=TEMPERATURE,
            system=prompts.SYSTEM,
            messages=[{"role": "user", "content": prompt}],
        )
    except Exception as e:  # 네트워크/인증/레이트리밋 등
        logger.warning("Anthropic 호출 실패: %s", e)
        return {"skipped": True, "reason": f"Anthropic 호출 실패: {e}"}

    text = msg.content[0].text
    result = _extract_json(text)
    result = _verify_mitre(result)

    # 재현성 메타데이터
    result["_meta"] = {
        "model": MODEL,
        "temperature": TEMPERATURE,
        "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16],
    }
    _write_audit_log(context, prompt, text, result)
    return result


def _verify_mitre(result: dict) -> dict:
    """AI 가 준 MITRE 매핑의 ID 를 검증해 환각을 표시한다."""
    if "mitre_attack" in result:
        checked = mitre.verify_mappings(result["mitre_attack"])
        result["mitre_attack"] = checked["mappings"]
        if checked["fabricated"]:
            result.setdefault("warnings", []).append(
                f"형식이 잘못된 MITRE ID(환각 의심): {checked['fabricated']}"
            )
    return result


def _extract_json(text: str) -> dict:
    """모델 응답에서 JSON 객체를 견고하게 추출.

    모델이 ```json 코드펜스나 앞뒤 설명을 붙여도 첫 번째 {...} 블록을 파싱한다.
    """
    # 1) 코드펜스 제거
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidate = fenced.group(1) if fenced else None
    # 2) 펜스 없으면 첫 { 부터 마지막 } 까지
    if candidate is None:
        start, end = text.find("{"), text.rfind("}")
        candidate = text[start : end + 1] if start != -1 and end != -1 else text
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        return {"raw": text, "warning": "JSON 파싱 실패 — 응답 형식 확인 필요"}


def _write_audit_log(context: dict, prompt: str, raw: str, result: dict) -> None:
    """호출 내역을 JSON 으로 남겨 재현/추적을 가능하게 한다. 실패해도 분석은 계속."""
    try:
        _LOG_DIR.mkdir(exist_ok=True)
        sha = context.get("input", {}).get("sha256", "unknown")[:16]
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        record = {
            "timestamp": ts,
            "sample_sha256": context.get("input", {}).get("sha256"),
            "model": MODEL,
            "temperature": TEMPERATURE,
            "prompt": prompt,
            "raw_response": raw,
            "parsed_verdict": result.get("verdict"),
        }
        (_LOG_DIR / f"{sha}_{ts}.ai.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception as e:  # 로깅 실패가 분석을 막으면 안 됨
        logger.debug("감사 로그 기록 실패: %s", e)
