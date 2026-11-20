"""MITRE ID 검증 + 판정 불일치 테스트."""
from src.ai import mitre
from src.ai.analyzer import _verify_mitre
from src.reporting.render import _verdict_mismatch


def test_classify_valid_base():
    assert mitre.classify("T1059") == "valid"


def test_classify_valid_subtechnique():
    assert mitre.classify("T1059.001") == "valid"  # base 가 known


def test_classify_wellformed_but_unknown():
    assert mitre.classify("T1999") == "unverified"  # 형식OK, 목록외


def test_classify_fabricated_format():
    assert mitre.classify("T9") == "invalid"
    assert mitre.classify("TX1059") == "invalid"
    assert mitre.classify("hacking") == "invalid"


def test_verify_mappings_flags_fabricated():
    result = _verify_mitre({"mitre_attack": [
        {"id": "T1055", "name": "Process Injection"},
        {"id": "지어낸거", "name": "Fake"},
    ]})
    statuses = {m["id"]: m["status"] for m in result["mitre_attack"]}
    assert statuses["T1055"] == "valid"
    assert statuses["지어낸거"] == "invalid"
    assert result.get("warnings")  # 환각 경고가 달려야 함


def test_verdict_mismatch_detects_conflict():
    assert _verdict_mismatch("high", "likely_benign") is True
    assert _verdict_mismatch("minimal", "malicious") is True


def test_verdict_mismatch_agreement():
    assert _verdict_mismatch("high", "malicious") is False
    assert _verdict_mismatch("minimal", "likely_benign") is False
    assert _verdict_mismatch(None, "malicious") is False
