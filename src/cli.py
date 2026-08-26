"""진입점 CLI.

사용 예:
    python -m src.cli static samples/eicar.txt
    python -m src.cli full   samples/eicar.txt
"""
from __future__ import annotations

import argparse
import json
import sys

from . import pipeline
from .reporting import render


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI 기반 악성코드 분석 자동화")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_static = sub.add_parser("static", help="정적 분석만 (안전, 키 불필요)")
    p_static.add_argument("sample")

    p_full = sub.add_parser("full", help="전체 파이프라인 (인텔/AI 포함)")
    p_full.add_argument("sample")
    p_full.add_argument("--report", action="store_true", help="Markdown 리포트 저장")

    args = parser.parse_args(argv)

    if args.cmd == "static":
        ctx = pipeline.run_static(args.sample)
        print(json.dumps(ctx.to_dict(), ensure_ascii=False, indent=2))
    elif args.cmd == "full":
        ctx = pipeline.run_full(args.sample)
        print(json.dumps(ctx.to_dict(), ensure_ascii=False, indent=2))
        if args.report:
            path = render.save(ctx.to_dict())
            print(f"\n리포트 저장: {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
