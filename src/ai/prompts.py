"""AI 분석용 프롬프트 (Phase 3).

프롬프트 설계가 이 프로젝트의 핵심 실력 포인트입니다.
- 역할/제약을 명확히
- 근거 인용 요구(환각 방지)
- 구조화된(JSON) 출력 강제
"""

SYSTEM = """당신은 악성코드 분석을 돕는 위협 인텔리전스 분석가입니다.
주어진 '정형 분석 데이터'(정적/동적 분석 결과, 위협 인텔 조회 결과)만을 근거로
판단하세요. 데이터에 없는 내용을 추측하지 말고, 불확실하면 그렇게 명시하세요.
바이너리를 직접 실행하거나 리버싱한 척하지 마세요 — 당신은 제공된 데이터만 해석합니다.
"""

ANALYSIS_TEMPLATE = """다음은 한 검체의 자동 분석 결과(JSON)입니다.

```json
{context_json}
```

이 데이터만을 근거로 아래 JSON 형식으로 답하세요:

{{
  "verdict": "malicious | suspicious | likely_benign | unknown",
  "confidence": "high | medium | low",
  "summary": "분석가용 3~5문장 요약 (근거가 된 지표를 언급)",
  "key_indicators": ["판단 근거가 된 구체적 지표들"],
  "mitre_attack": [{{"id": "T1059", "name": "...", "why": "이 데이터의 무엇 때문인지"}}],
  "recommended_actions": ["대응/추가 조사 권고"]
}}
"""
