import pytest

from app.crypto_checks import analyze_crypto_config
from app.models import CheckStatus


def test_detects_weak_hash_tls_bypass_and_randomness():
    source = "hashlib.md5(data)\nverify = False\nsecret = math.random()\n"
    found = {x.check_id: x for x in analyze_crypto_config("app.py", source)}
    assert found["CRYPTO-165"].status == CheckStatus.FAIL
    assert found["CRYPTO-167"].status == CheckStatus.FAIL
    assert found["CRYPTO-170"].status == CheckStatus.FAIL


def test_safe_and_invalid_inputs():
    assert len(analyze_crypto_config("app.py", "AESGCM(key)\nverify = True")) == 8
    with pytest.raises(ValueError): analyze_crypto_config("image.png", "x")
    with pytest.raises(ValueError): analyze_crypto_config("app.py", "x" * 200001)
