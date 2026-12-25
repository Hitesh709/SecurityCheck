import pytest

from app.headers_checks import analyze_headers_config
from app.models import CheckStatus


def test_flags_unsafe_headers_and_mixed_content():
    source = "Content-Security-Policy: script-src unsafe-inline\nX-Frame-Options: disabled\nscript src='http://cdn.example/x.js'\n"
    found = {x.check_id: x for x in analyze_headers_config(source)}
    assert found["HDR-173"].status == CheckStatus.FAIL
    assert found["HDR-175"].status == CheckStatus.FAIL
    assert found["HDR-180"].status == CheckStatus.FAIL


def test_safe_sample_and_bounds():
    assert len(analyze_headers_config("Content-Security-Policy: default-src 'self'\nStrict-Transport-Security: max-age=31536000")) == 8
    with pytest.raises(ValueError): analyze_headers_config("")
    with pytest.raises(ValueError): analyze_headers_config(("x" * 200001))
