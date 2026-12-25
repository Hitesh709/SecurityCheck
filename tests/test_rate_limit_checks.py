import pytest

from app.models import CheckStatus
from app.rate_limit_checks import analyze_rate_limit_config

def test_flags_unthrottled_auth_and_unbounded_limits():
    source = "rate_limit = disabled\nlogin_endpoint = /login\nmax_upload = unlimited\npage_size = request.query\n"
    results = {r.check_id: r for r in analyze_rate_limit_config("settings.py", source)}
    assert results["RATE-141"].status == CheckStatus.FAIL
    assert results["RATE-142"].status == CheckStatus.FAIL
    assert results["RATE-143"].status == CheckStatus.FAIL
    assert results["RATE-145"].status == CheckStatus.FAIL

def test_bounded_controls_do_not_trigger_direct_rules():
    source = "rate_limit = 60/minute\nmax_upload = 10MB\nmax_page_size = 100\nrequest_timeout = 15\n"
    results = analyze_rate_limit_config("settings.py", source)
    assert len(results) == 8
    assert all(r.status == CheckStatus.PASS for r in results)

def test_rejects_invalid_input():
    with pytest.raises(ValueError): analyze_rate_limit_config("image.png", "x")
    with pytest.raises(ValueError): analyze_rate_limit_config("app.py", "x" * 200001)
