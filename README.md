# Threat Intel Automation — AI 기반 악성코드 분석 자동화

검체(파일) 또는 샌드박스 리포트를 입력하면 **정적/동적 분석 → 위협 인텔 조회 → AI 요약·판단 → 리포트 생성**까지 자동으로 수행하는 파이프라인.

> ⚠️ **안전 먼저**: 실제 악성 검체를 메인 PC에서 직접 실행하지 마세요. 반드시 [docs/safety.md](docs/safety.md)를 먼저 읽으세요.

## 무엇을 하나

```
 [검체 파일]                         [샌드박스 리포트 JSON]
      │                                      │
      ▼                                      ▼
┌─────────────┐                     ┌──────────────────┐
│ 정적 분석    │                     │ 동적 분석(수집)   │
│ 해시/PE/문자열│                     │ 행위/네트워크/IOC │
│ /YARA        │                     └──────────────────┘
└─────────────┘                              │
      │                                      │
      └──────────────┬───────────────────────┘
                     ▼
            ┌──────────────────┐
            │ 위협 인텔 조회    │  VirusTotal / AbuseIPDB
            └──────────────────┘
                     ▼
            ┌──────────────────┐
            │ 🤖 AI 분석/요약   │  위험도 판단 · MITRE 매핑 · 리포트
            └──────────────────┘
                     ▼
              [Markdown 리포트]
```

**규칙 기반 도구가 데이터를 뽑고, AI(LLM)는 그 정형 데이터를 해석·서술**합니다. LLM이 바이너리를 직접 실행/리버싱하지 않습니다.

## 빠른 시작

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env   # 키 채우기 (Windows). macOS/Linux는 cp

# 안전한 테스트 파일로 정적 분석 파이프라인 검증
python -m src.cli static samples/eicar.txt
```

## 개발 로드맵

- [ ] **Phase 1** 정적 분석기 (AI 없음) — 해시/PE/문자열/YARA
- [ ] **Phase 2** 위협 인텔 조회 — VirusTotal 등 API
- [ ] **Phase 3** AI 분석 — 위험도 판단·요약·MITRE ATT&CK 매핑
- [ ] **Phase 4** 동적 분석 리포트 수집 경로 연결
- [ ] **Phase 5** 리포트 렌더링 + CLI 통합

자세한 설계는 [docs/architecture.md](docs/architecture.md) 참고.

## 라이선스 / 목적

교육 및 방어적 보안 연구 목적. 실제 검체 취급 시 소속 조직의 정책과 법규를 준수하세요.
