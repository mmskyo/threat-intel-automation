"""진입점 CLI.

사용 예:
    python -m src.cli static samples/eicar.txt
    python -m src.cli full   samples/sample.exe
    python -m src.cli full   samples/sample.exe --sandbox-report reports/sandbox.json
    python -m src.cli full   samples/sample.exe --no-ai --no-intel   # 키 없이 로컬만
    python -m src.cli enrich collected.json                           # 수집기 JSON 에 인텔+AI

split 워크플로우 (격리 VM):
    [VM]   python -m src.collector sample.exe -o collected.json
    [호스트] python -m src.cli enrich collected.json
"""
from __future__ import annotations

import argparse
import json
import sys

from dotenv import load_dotenv

from . import pipeline
from .reporting import render

# Windows 콘솔(cp1252/cp949) 에서 한글·이모지 출력 시 UnicodeEncodeError 방지
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

load_dotenv()  # .env 의 API 키 로드


def _enrich(args) -> dict:
    """수집기 JSON(정적+동적 완료)에 인텔/AI 를 덧붙인다.

    검체 원본 없이 수집된 데이터만으로 동작한다 (VT 는 sha256 로 조회).
    """
    with open(args.collected, encoding="utf-8") as f:
        data = json.load(f)

    sha256 = data.get("input", {}).get("sha256")

    # 위협 인텔 (해시 기반)
    if not args.no_intel and sha256:
        from .threat_intel import virustotal
        data.setdefault("intel", {})["virustotal"] = virustotal.lookup_hash(sha256)

    # 인텔이 붙었으니 규칙 기반 판정 재계산 (VT 반영)
    from .static_analysis import heuristics
    data["heuristics"] = heuristics.evaluate(data)

    # AI 분석
    if not args.no_ai:
        from .ai import analyzer
        data["ai"] = analyzer.analyze(data)
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI 기반 악성코드 분석 자동화")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_static = sub.add_parser("static", help="정적 분석만 (안전, 키 불필요)")
    p_static.add_argument("sample")

    p_full = sub.add_parser("full", help="전체 파이프라인 (인텔/AI 포함)")
    p_full.add_argument("sample")
    p_full.add_argument("--sandbox-report", help="샌드박스 behavior 리포트(JSON) 경로")
    p_full.add_argument("--no-intel", action="store_true", help="위협 인텔 조회 건너뛰기")
    p_full.add_argument("--no-ai", action="store_true", help="AI 분석 건너뛰기")
    p_full.add_argument("--no-report", action="store_true", help="Markdown 리포트 저장 안 함")

    p_enrich = sub.add_parser(
        "enrich", help="수집기 JSON 을 받아 인텔+AI+리포트 (인터넷 되는 호스트에서)")
    p_enrich.add_argument("collected", help="src.collector 가 만든 JSON 경로")
    p_enrich.add_argument("--no-intel", action="store_true")
    p_enrich.add_argument("--no-ai", action="store_true")
    p_enrich.add_argument("--no-report", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "static":
        ctx = pipeline.run_static(args.sample)
        print(json.dumps(ctx.to_dict(), ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "enrich":
        data = _enrich(args)
    else:  # full
        ctx = pipeline.run_full(
            args.sample,
            sandbox_report=args.sandbox_report,
            use_intel=not args.no_intel,
            use_ai=not args.no_ai,
        )
        data = ctx.to_dict()

    print(json.dumps(data, ensure_ascii=False, indent=2))

    # 사람이 읽기 쉬운 한 줄 요약 (stderr)
    risk = data.get("heuristics", {}).get("risk", "?")
    ai_verdict = data.get("ai", {}).get("verdict", "미실행")
    print(f"\n[요약] 규칙기반 위험도={risk} / AI판정={ai_verdict}", file=sys.stderr)

    if not args.no_report:
        path = render.save(data)
        print(f"[리포트] {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
