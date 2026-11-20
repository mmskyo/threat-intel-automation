"""파이프라인 통합 테스트 (키/네트워크 불필요)."""
import json

from src import pipeline
from src.reporting import render


def test_run_static_fills_context(tmp_path):
    f = tmp_path / "s.bin"
    f.write_bytes(b"hello http://c2.test 1.2.3.4")
    ctx = pipeline.run_static(f)
    assert ctx.input["sha256"]
    assert ctx.static["hashes"]["size"] == f.stat().st_size
    assert "http://c2.test" in ctx.iocs["urls"]


def test_run_full_skips_intel_and_ai_without_keys(tmp_path):
    """키 없이도 크래시 없이 heuristics 까지는 항상 채워져야 한다."""
    f = tmp_path / "x.bin"
    f.write_bytes(b"cmd.exe http://evil.test")
    ctx = pipeline.run_full(f, use_intel=False, use_ai=False)
    assert ctx.heuristics  # 규칙 기반은 항상 실행
    assert ctx.heuristics["risk"] in {"minimal", "low", "medium", "high"}
    assert ctx.ai == {}  # use_ai=False → 미실행


def test_sandbox_report_merges_iocs(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"benign")
    report = tmp_path / "sandbox.json"
    report.write_text(json.dumps({
        "processes": [{"name": "evil.exe"}],
        "network": {
            "connections": [{"ip": "9.9.9.9"}],
            "dns": [{"domain": "c2.sandbox.test"}],
        },
        "dropped": [],
    }), encoding="utf-8")

    ctx = pipeline.run_full(f, sandbox_report=report, use_intel=False, use_ai=False)
    assert ctx.dynamic is not None
    assert "9.9.9.9" in ctx.iocs["ips"]
    assert "c2.sandbox.test" in ctx.iocs["domains"]


def test_report_renders_and_defangs(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"http://evil.test")
    ctx = pipeline.run_full(f, use_intel=False, use_ai=False)
    md = render.render_markdown(ctx.to_dict())
    assert "# 악성코드 분석 리포트" in md
    assert "hxxp://evil[.]test" in md  # 디팽잉 확인
