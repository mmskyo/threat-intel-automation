"""문자열 추출 + IOC 필터 + 디팽잉 테스트."""
from src.static_analysis import strings_extractor as se


def test_extracts_wide_utf16_strings(tmp_path):
    """UTF-16LE(와이드) 문자열도 추출되어야 한다 (ASCII 전용이면 놓침)."""
    f = tmp_path / "wide.bin"
    f.write_bytes(b"ascii_only " + "http://wide-c2.example.net".encode("utf-16-le"))
    strings = se.extract_strings(f)
    assert any("wide-c2.example.net" in s for s in strings)


def test_iocs_from_wide_url(tmp_path):
    f = tmp_path / "w.bin"
    f.write_bytes("http://evil.example.net".encode("utf-16-le"))
    iocs = se.extract_iocs(se.extract_strings(f))
    assert "http://evil.example.net" in iocs["urls"]


def test_file_extensions_not_treated_as_domains():
    """cmd.exe / sample.dll 같은 파일명은 도메인 오탐에서 제외돼야 한다."""
    iocs = se.extract_iocs(["cmd.exe", "sample.dll", "evil.ru"])
    assert "cmd.exe" not in iocs["domains"]
    assert "sample.dll" not in iocs["domains"]
    assert "evil.ru" in iocs["domains"]


def test_benign_domain_filtered():
    iocs = se.extract_iocs(["schemas.microsoft.com", "c2.badhost.io"])
    assert "schemas.microsoft.com" not in iocs["domains"]
    assert "c2.badhost.io" in iocs["domains"]


def test_invalid_ip_rejected():
    iocs = se.extract_iocs(["999.999.1.1", "8.8.8.8"])
    assert "999.999.1.1" not in iocs["ips"]
    assert "8.8.8.8" in iocs["ips"]


def test_defang():
    assert se.defang("http://evil.com") == "hxxp://evil[.]com"
    assert se.defang("user@bad.net") == "user[at]bad[.]net"
