"""오프라인 수집기 + 호스트 enrich split 워크플로우 테스트 (키/네트워크 불필요)."""
import argparse
import json

from src import cli, collector


def test_collector_writes_json_without_intel_ai(tmp_path):
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"MZ cmd.exe http://c2.test")
    out = tmp_path / "collected.json"

    collector.main([str(sample), "-o", str(out)])

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["heuristics"]  # 규칙 판정은 오프라인에서도 나옴
    assert data["intel"] == {}  # 인텔 미실행
    assert data["ai"] == {}     # AI 미실행
    assert data["input"]["sha256"]


def test_enrich_adds_heuristics_without_keys(tmp_path):
    """수집기 JSON 을 enrich 하면(키 없어도) heuristics 가 재계산되고 크래시 없어야."""
    collected = tmp_path / "c.json"
    collected.write_text(json.dumps({
        "input": {"path": "x", "sha256": "a" * 64},
        "static": {"pe": {"is_pe": False}, "yara": []},
        "iocs": {}, "intel": {}, "heuristics": {}, "ai": {}, "dynamic": None,
    }), encoding="utf-8")

    args = argparse.Namespace(collected=str(collected), no_intel=True, no_ai=True)
    data = cli._enrich(args)
    assert data["heuristics"]["risk"] in {"minimal", "low", "medium", "high"}
    assert data["ai"] == {}  # no_ai → 변화 없음
