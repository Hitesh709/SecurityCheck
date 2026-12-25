import pytest

from app.models import CheckStatus
from app.secrets_checks import analyze_secrets_config


def test_detects_hardcoded_and_logged_secret():
    text = "API_KEY = 'supersecretvalue123'\nlogger.info(token)\n"
    found = {x.check_id: x for x in analyze_secrets_config("settings.py", text)}
    assert found["SECR-157"].status == CheckStatus.FAIL
    assert found["SECR-158"].status == CheckStatus.FAIL


def test_detects_plaintext_and_weak_random():
    text = "password_storage = plaintext\nsecret = math.random()\n"
    found = {x.check_id: x for x in analyze_secrets_config("app.js", text)}
    assert found["SECR-159"].status == CheckStatus.FAIL
    assert found["SECR-160"].status == CheckStatus.FAIL


def test_safe_sample_and_bounds():
    assert len(analyze_secrets_config("app.py", "secrets = load_from_vault()")) == 8
    with pytest.raises(ValueError): analyze_secrets_config("image.png", "x")
    with pytest.raises(ValueError): analyze_secrets_config("app.py", "x" * 200001)
