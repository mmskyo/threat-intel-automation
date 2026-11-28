# 32비트 격리 VM(Windows 7) 배포 가이드

격리된 분석 VM에서는 **수집기(collector)** 만 돌린다 — 정적 분석 + 동적 리포트 정규화 +
규칙 기반 1차 판정. 인터넷이 필요한 위협 인텔·AI 분석은 VM 밖(호스트)에서 수행한다.

```
[32비트 격리 VM / Win7 / Python 3.8]        [인터넷 되는 호스트]
  python -m src.collector sample.exe   ──JSON 파일 복사──▶  python -m src.cli enrich collected.json
  → collected.json (정적+동적+규칙판정)                     → 인텔 + AI + 최종 리포트
```

이 구조의 이점:
- 격리 VM이 클라우드로 데이터를 보내지 않음 (보안)
- VM에는 무거운 의존성(anthropic/requests) 불필요 → 32비트 설치 문제 최소화
- VM은 pefile + yara 만 있으면 됨 (yara 는 선택)

---

## 1. VM 준비 (Windows 7, 32비트)

### Python 3.8 설치
Windows 7 을 공식 지원하는 **마지막 Python 은 3.8** 이다. 32비트 설치 파일을 받는다:

- `python-3.8.10.exe` (32-bit, "Windows installer (32-bit)")
- 설치 시 **Add Python to PATH** 체크

> 3.9+ 는 Win7 미지원. XP 라면 3.4 가 한계이며 현재 코드와 호환되지 않는다.

### 코드 복사
이 저장소 폴더 전체를 VM으로 복사한다 (USB/공유). `.venv`, `reports`, `logs` 는 빼도 됨.

---

## 2. 오프라인 의존성 설치 (인터넷 없는 VM)

VM에 인터넷이 없으므로, **인터넷 되는 PC에서 휠을 미리 받아** VM으로 옮긴다.

### (A) 인터넷 되는 PC에서 — 32비트 Python 3.8 용 휠 다운로드
```bash
pip download -d wheels_win32 ^
  --only-binary=:all: --platform win32 --python-version 38 --implementation cp ^
  pefile yara-python==4.5.1
```
- `pefile` 은 순수 파이썬이라 어떤 환경에서 받아도 됨
- `yara-python==4.5.1` → `yara_python-4.5.1-cp38-cp38-win32.whl` (cp38 win32 지원 마지막 버전)

`wheels_win32` 폴더를 VM으로 복사.

### (B) VM에서 — 오프라인 설치
```bash
python -m pip install --no-index --find-links wheels_win32 -r requirements-collector.txt
```

> yara 휠 설치가 끝내 안 되면 그 줄을 빼고 `pefile` 만 설치해도 된다.
> YARA 매칭만 빠지고 해시·PE·문자열·IOC·규칙판정은 정상 동작한다.

---

## 3. 수집기 실행 (VM)

```bash
# 정적 분석만
python -m src.collector C:\samples\sample.exe -o collected.json

# 동적 리포트(ANY.RUN JSON)도 함께
python -m src.collector C:\samples\sample.exe --sandbox-report anyrun.json -o collected.json
```

`collected.json` 에는 정적 분석 + (있으면)동적 + IOC + 규칙 기반 위험도가 담긴다.
이 파일을 호스트로 옮긴다 (읽기 전용 공유/USB).

---

## 4. 호스트에서 마무리 (인터넷 필요)

```bash
# .env 에 ANTHROPIC_API_KEY / VIRUSTOTAL_API_KEY 설정 후
python -m src.cli enrich collected.json
```

VirusTotal 조회(해시 기반) + AI 분석 + MITRE 매핑 + Markdown 리포트까지 완성된다.
검체 원본 없이 `collected.json` 만으로 동작한다.

---

## 요약

| 위치 | 명령 | 필요 의존성 | 인터넷 |
|------|------|-------------|--------|
| 격리 VM | `src.collector` | pefile (+yara) | 불필요 |
| 호스트 | `src.cli enrich` | 전체 requirements | 필요 |
