import pytest

from app.models import CheckStatus
from app.ssrf_checks import analyze_ssrf_config


def test_detects_user_controlled_fetch_and_prefix_validation():
    source = "requests.get(request.args['url'])\nif url.startswith('https://trusted.example'): pass\n"
    results = {r.check_id: r for r in analyze_ssrf_config("app.py", source)}
    assert results["SSRF-149"].status == CheckStatus.FAIL
    assert results["SSRF-150"].status == CheckStatus.FAIL


def test_detects_redirects_and_unbounded_response():
    source = "allow_redirects = True\nresponse_size = unlimited\n"
    results = {r.check_id: r for r in analyze_ssrf_config("settings.py", source)}
    assert results["SSRF-152"].status == CheckStatus.FAIL
    assert results["SSRF-155"].status == CheckStatus.FAIL


def test_safe_sample_and_input_validation():
    source = "fetch_timeout = 10\nmax_response_bytes = 100000\n"
    results = analyze_ssrf_config("app.py", source)
    assert len(results) == 8
    assert all(r.status == CheckStatus.PASS for r in results)
    with pytest.raises(ValueError):
        analyze_ssrf_config("image.png", "x")
    with pytest.raises(ValueError):
        analyze_ssrf_config("app.py", "x" * 200001)
