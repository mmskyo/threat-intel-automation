# 아키텍처 설계

## 설계 원칙

1. **단계 분리**: 각 분석 단계는 독립 모듈. 한 단계 결과(JSON)가 다음 단계 입력.
2. **규칙 vs AI 분리**: 데이터 추출은 결정론적 도구, 해석/서술만 LLM.
3. **동적 분석은 인터페이스로 추상화**: 직접 실행 없이 샌드박스 리포트를 수집하는
   경로를 기본 구현으로 두고, 나중에 실제 샌드박스 연동을 붙일 수 있게 함.
4. **정형 데이터 계약**: 모든 단계는 공통 `AnalysisContext`(dict/dataclass)를 채워 나감.

## 데이터 흐름

```
파일 ─▶ StaticAnalyzer ─┐
                        ├─▶ AnalysisContext ─▶ ThreatIntel ─▶ AIAnalyzer ─▶ Report
샌드박스JSON ─▶ Dynamic ─┘        (누적 dict)      (평판 조회)     (LLM 해석)   (md)
```

### AnalysisContext (단계 간 공통 계약)

```python
{
  "input": {"path": ..., "sha256": ...},
  "static": {"hashes": {...}, "pe": {...}, "strings": [...], "yara": [...]},
  "dynamic": {"processes": [...], "network": [...], "files": [...]} | None,
  "iocs": {"ips": [...], "domains": [...], "urls": [...], "hashes": [...]},
  "intel": {"virustotal": {...}},
  "ai": {"verdict": ..., "summary": ..., "mitre": [...]},
}
```

## 모듈 맵

| 모듈 | 역할 | Phase |
|------|------|-------|
| `src/cli.py` | 진입점, 서브커맨드(static/full/ingest) | 1 |
| `src/pipeline.py` | 단계 오케스트레이션 | 1 |
| `src/static_analysis/` | 해시·PE·문자열·YARA | 1 |
| `src/threat_intel/` | VirusTotal 등 평판 조회 | 2 |
| `src/ai/` | LLM 프롬프트·분석 | 3 |
| `src/dynamic_analysis/` | 샌드박스 리포트 수집·정규화 | 4 |
| `src/reporting/` | Markdown 리포트 렌더 | 5 |

## 확장 포인트

- **동적 분석 실연동**: `dynamic_analysis/sandbox_base.py`의 인터페이스를 구현해
  Cuckoo/CAPE/온라인 API 연동 추가.
- **인텔 소스 추가**: `threat_intel/`에 AbuseIPDB, OTX 등 모듈 추가.
- **출력 포맷**: `reporting/`에 HTML/STIX/MISP export 추가.
