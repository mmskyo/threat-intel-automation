"""ANY.RUN 리포트 정규화 + 동적 신호 반영 테스트."""
from pathlib import Path

from src.dynamic_analysis import report_ingest
from src.static_analysis import heuristics

_FIXTURE = Path(__file__).parent / "fixtures" / "anyrun_sample.json"


def test_ingest_normalizes_anyrun():
    d = report_ingest.ingest(_FIXTURE)
    assert d["source"] == "anyrun"
    assert d["sandbox_verdict"] == "malicious"
    # 프로세스
    names = {p["name"] for p in d["processes"]}
    assert "sample.exe" in names and "powershell.exe" in names
    # 네트워크 — connections/dns/http 에서 추출
    assert "45.77.12.34" in d["network"]["ips"]
    assert "c2.evilhost.ru" in d["network"]["domains"]
    assert "http://c2.evilhost.ru/gate.php" in d["network"]["urls"]
    # 파일
    assert any("payload.bin" in f for f in d["files"])


def test_normalize_tolerates_flat_structure():
    """'analysis' 래핑이 없어도(평탄 구조) 동작해야 한다."""
    raw = {
        "verdict": "suspicious",
        "processes": [{"pid": 1, "name": "x.exe"}],
        "network": {"dns": [{"domain": "a.test"}]},
    }
    d = report_ingest.normalize_anyrun(raw)
    assert d["sandbox_verdict"] == "suspicious"
    assert d["processes"][0]["name"] == "x.exe"
    assert "a.test" in d["network"]["domains"]


def test_normalize_handles_empty_report():
    d = report_ingest.normalize_anyrun({})
    assert d["processes"] == []
    assert d["network"] == {"ips": [], "domains": [], "urls": []}
    assert d["sandbox_verdict"] is None


def test_sandbox_verdict_boosts_heuristics():
    ctx = {
        "static": {"pe": {"is_pe": False}, "yara": []},
        "iocs": {},
        "intel": {},
        "dynamic": {"sandbox_verdict": "malicious"},
    }
    result = heuristics.evaluate(ctx)
    assert result["risk"] == "medium"  # +6 → medium
    assert any("샌드박스" in r for r in result["reasons"])
