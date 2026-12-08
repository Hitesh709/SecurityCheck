import pytest

from app.models import CheckStatus
from app.privacy_checks import analyze_privacy_content


def test_detects_common_personal_identifiers_without_echoing_values():
    content = """Contact: jane.doe@example.com
Phone: 9876543210
Aadhaar: 1234 5678 9012
PAN: ABCDE1234F
"""
    results = {result.check_id: result for result in analyze_privacy_content(content)}
    for check_id in ("PRIV-085", "PRIV-086", "PRIV-087", "PRIV-088"):
        assert results[check_id].status == CheckStatus.FAIL
        assert "line(s)" in results[check_id].evidence
    assert "jane.doe" not in str(results)
    assert "9876543210" not in str(results)
    assert "1234 5678 9012" not in str(results)


def test_detects_jwt_and_private_key_markers_without_echoing_secrets():
    content = """token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456
-----BEGIN PRIVATE KEY-----
"""
    results = {result.check_id: result for result in analyze_privacy_content(content)}
    assert results["PRIV-089"].status == CheckStatus.FAIL
    assert results["PRIV-090"].status == CheckStatus.FAIL
    assert "eyJ" not in str(results)


def test_detects_sensitive_field_names_and_luhn_valid_card():
    content = '{"aadhaar": "masked", "card": "4111 1111 1111 1111"}'
    results = {result.check_id: result for result in analyze_privacy_content(content)}
    assert results["PRIV-091"].status == CheckStatus.FAIL
    assert results["PRIV-092"].status == CheckStatus.FAIL
    assert "4111" not in str(results)


def test_ignores_luhn_invalid_card_candidate_and_enforces_size_limit():
    results = {result.check_id: result for result in analyze_privacy_content("4111 1111 1111 1112")}
    assert results["PRIV-092"].status == CheckStatus.PASS
    with pytest.raises(ValueError):
        analyze_privacy_content("x" * 200_001)
