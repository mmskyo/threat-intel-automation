"""규칙 기반 판정 테스트."""
from src.static_analysis import heuristics


def _ctx(**static):
    return {"static": static, "iocs": {}, "intel": {}}


def test_minimal_when_nothing_suspicious():
    result = heuristics.evaluate(_ctx(pe={"is_pe": False}, yara=[]))
    assert result["risk"] == "minimal"
    assert result["score"] == 0


def test_yara_match_raises_score():
    ctx = _ctx(pe={"is_pe": False}, yara=[{"rule": "EvilRule"}])
    result = heuristics.evaluate(ctx)
    assert result["score"] >= 4
    assert any("EvilRule" in r for r in result["reasons"])


def test_high_entropy_section_flagged():
    ctx = _ctx(pe={"is_pe": True, "sections": [{"name": ".text", "entropy": 7.9}]}, yara=[])
    result = heuristics.evaluate(ctx)
    assert any("엔트로피" in r for r in result["reasons"])


def test_suspicious_imports_detected():
    ctx = _ctx(
        pe={"is_pe": True, "imports": ["KERNEL32.dll!CreateRemoteThread",
                                       "KERNEL32.dll!VirtualAllocEx"]},
        yara=[],
    )
    result = heuristics.evaluate(ctx)
    assert "CreateRemoteThread" in result["suspicious_imports"]
    assert "VirtualAllocEx" in result["suspicious_imports"]


def test_virustotal_detections_boost_score():
    ctx = {"static": {"pe": {"is_pe": False}, "yara": []}, "iocs": {},
           "intel": {"virustotal": {"found": True, "malicious": 40}}}
    result = heuristics.evaluate(ctx)
    assert result["risk"] == "high"


def test_risk_thresholds():
    assert heuristics._score_to_risk(0) == "minimal"
    assert heuristics._score_to_risk(2) == "low"
    assert heuristics._score_to_risk(5) == "medium"
    assert heuristics._score_to_risk(9) == "high"
