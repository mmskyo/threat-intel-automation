"""오프라인 수집기 — 32비트 격리 분석 VM(Windows 7)용.

정적 분석 + (선택)동적 리포트 정규화 + 규칙 기반 1차 판정까지 수행한다.
인터넷/클라우드 의존성이 전혀 없다 (pefile + yara 만, yara 는 선택).
결과 JSON 을 인터넷 되는 호스트로 옮겨 `cli.py enrich` 로 인텔/AI 분석을 마저 돌린다.

실행:
    python -m src.collector <검체> [--sandbox-report report.json] [-o out.json]

Python 3.8 호환 (Win7 지원 마지막 버전). anthropic/requests/dotenv 를 import 하지 않음.
"""
from __future__ import annotations

import argparse
import json
import sys

from . import pipeline

# Windows 콘솔(cp949 등)에서 한글 출력 시 UnicodeEncodeError 방지
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="오프라인 수집기 (정적+동적+규칙판정, 인터넷 불필요)"
    )
    parser.add_argument("sample", help="분석할 검체 경로")
    parser.add_argument("--sandbox-report", help="샌드박스 behavior 리포트(JSON) 경로")
    parser.add_argument("-o", "--output", help="결과 JSON 저장 경로 (생략 시 stdout)")
    args = parser.parse_args(argv)

    # 인텔/AI 는 끈다 → 외부 네트워크/의존성 없이 정적+동적+heuristics 만
    ctx = pipeline.run_full(
        args.sample,
        sandbox_report=args.sandbox_report,
        use_intel=False,
        use_ai=False,
    )
    data = ctx.to_dict()
    payload = json.dumps(data, ensure_ascii=False, indent=2)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(payload)
        risk = data.get("heuristics", {}).get("risk", "?")
        print(f"[수집완료] 위험도={risk} / 저장: {args.output}", file=sys.stderr)
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
