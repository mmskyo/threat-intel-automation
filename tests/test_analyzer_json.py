"""AI 응답 JSON 추출 견고성 테스트 (API 호출 없음)."""
from src.ai.analyzer import _extract_json


def test_plain_json():
    assert _extract_json('{"verdict": "malicious"}')["verdict"] == "malicious"


def test_json_in_code_fence():
    text = 'Here is my analysis:\n```json\n{"verdict": "suspicious"}\n```\nDone.'
    assert _extract_json(text)["verdict"] == "suspicious"


def test_json_with_surrounding_prose():
    text = 'Sure! {"verdict": "likely_benign", "confidence": "low"} 참고하세요.'
    result = _extract_json(text)
    assert result["verdict"] == "likely_benign"
    assert result["confidence"] == "low"


def test_invalid_json_returns_warning():
    result = _extract_json("완전히 JSON이 아닌 응답")
    assert "warning" in result
    assert "raw" in result
