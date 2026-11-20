"""파이프라인 오케스트레이션.

각 단계를 순서대로 호출해 AnalysisContext 를 채워 나갑니다.
Phase 진행에 따라 주석 처리된 단계를 활성화하세요.
"""
from __future__ import annotations

from pathlib import Path

from .context import AnalysisContext
from .static_analysis import hashes, heuristics, pe_parser, strings_extractor, yara_scan


def run_static(sample_path: str | Path) -> AnalysisContext:
    """Phase 1: 정적 분석만. (실행 위험 없음)"""
    ctx = AnalysisContext()
    h = hashes.compute_hashes(sample_path)
    ctx.input = {"path": str(sample_path), "sha256": h["sha256"]}

    strings = strings_extractor.extract_strings(sample_path)
    iocs = strings_extractor.extract_iocs(strings)

    ctx.static = {
        "hashes": h,
        "pe": pe_parser.parse_pe(sample_path),
        "yara": yara_scan.scan(sample_path),
        "string_count": len(strings),
    }
    ctx.add_iocs("urls", iocs["urls"])
    ctx.add_iocs("ips", iocs["ips"])
    ctx.add_iocs("domains", iocs["domains"])
    return ctx


def run_full(
    sample_path: str | Path,
    sandbox_report: str | Path | None = None,
    use_intel: bool = True,
    use_ai: bool = True,
) -> AnalysisContext:
    """전체 파이프라인.

    각 외부 의존 단계(인텔/AI)는 키가 없으면 내부에서 안전하게 skip 되므로,
    키 없이 호출해도 정적 분석 + 규칙 기반 판정까지는 항상 나옵니다.

    sandbox_report: 샌드박스 behavior 리포트(JSON) 경로. 주면 동적 분석 병합.
    """
    ctx = run_static(sample_path)

    # --- Phase 4: 동적 분석 리포트 병합 (있을 때) ---
    if sandbox_report:
        from .dynamic_analysis import report_ingest
        ctx.dynamic = report_ingest.ingest(sandbox_report)
        for kind in ("ips", "domains", "urls"):
            ctx.add_iocs(kind, ctx.dynamic.get("network", {}).get(kind, []) or [])

    # --- Phase 2: 위협 인텔 (키 없으면 skip) ---
    if use_intel:
        from .threat_intel import virustotal
        ctx.intel["virustotal"] = virustotal.lookup_hash(ctx.input["sha256"])

    # --- Phase 1.5: 규칙 기반 1차 판정 (항상 실행, 키 불필요) ---
    ctx.heuristics = heuristics.evaluate(ctx.to_dict())

    # --- Phase 3: AI 분석 (키 없으면 skip) ---
    if use_ai:
        from .ai import analyzer
        ctx.ai = analyzer.analyze(ctx.to_dict())

    return ctx
