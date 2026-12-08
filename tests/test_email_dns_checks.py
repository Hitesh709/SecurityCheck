# ruff: noqa: I001
import pytest

from app.models import CheckStatus
from app.email_dns_checks import analyze_email_dns


DNS = """example.com. 3600 IN MX 10 mail.example.com.
example.com. 3600 IN TXT "v=spf1 include:mail.example.net -all"
_dmarc.example.com. 3600 IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
s1._domainkey.example.com. 3600 IN TXT "v=DKIM1; k=rsa; p=PUBLICKEY"
"""


def test_email_dns_checks_pass_for_strong_supplied_records():
    results = analyze_email_dns("example.com", DNS, "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass")
    assert len(results) == 8
    assert all(item.status == CheckStatus.PASS for item in results)


def test_email_dns_checks_detect_missing_and_weak_records():
    sample = """example.com. IN TXT "v=spf1 +all"
example.com. IN TXT "v=spf1 ?all"
_dmarc.example.com. IN TXT "v=DMARC1; p=none"
"""
    results = analyze_email_dns("example.com", sample, "Authentication-Results: mx; spf=fail; dkim=none; dmarc=fail")
    failed = {item.check_id for item in results if item.status == CheckStatus.FAIL}
    assert failed == {"EMAIL-101", "EMAIL-103", "EMAIL-104", "EMAIL-106", "EMAIL-107", "EMAIL-108"}


def test_email_dns_check_marks_message_headers_not_applicable_when_absent():
    results = analyze_email_dns("example.com", DNS)
    assert results[-1].status == CheckStatus.NOT_APPLICABLE


@pytest.mark.parametrize("domain", ["", "bad domain", "-bad.example"])
def test_email_dns_rejects_invalid_domain(domain):
    with pytest.raises(ValueError):
        analyze_email_dns(domain, DNS)


def test_email_dns_rejects_empty_and_oversized_dns_input():
    with pytest.raises(ValueError):
        analyze_email_dns("example.com", " ")
    with pytest.raises(ValueError):
        analyze_email_dns("example.com", "x" * 200_001)
