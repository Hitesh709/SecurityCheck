import pytest

from app.scanner import validate_public_target


def test_private_ipv4_target_is_blocked():
    with pytest.raises(ValueError, match="Private"):
        validate_public_target("http://127.0.0.1")


def test_private_ipv6_target_is_blocked():
    with pytest.raises(ValueError, match="Private"):
        validate_public_target("http://[::1]")


def test_non_http_scheme_is_blocked():
    with pytest.raises(ValueError, match="Only valid"):
        validate_public_target("file:///etc/passwd")


def test_embedded_url_credentials_are_blocked():
    with pytest.raises(ValueError, match="credentials"):
        validate_public_target("https://user:pass@example.com")


def test_public_ip_literal_is_accepted_without_dns_lookup():
    assert validate_public_target("https://8.8.8.8") == "8.8.8.8"
