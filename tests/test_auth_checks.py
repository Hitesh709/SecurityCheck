import pytest
from fastapi.testclient import TestClient

from app.auth_checks import analyze_auth_config
from app.main import app

client = TestClient(app)


def test_auth_analysis_detects_eight_configuration_risks():
    content = """JWT_ALGORITHM = "none"
verify_exp = false
verify_iss = false
JWT_SECRET = "hardcoded-secret-value"
password_hash = hashlib.md5(password.encode()).hexdigest()
SESSION_COOKIE_HTTPONLY = false
SESSION_COOKIE_SECURE = false
session_regenerate = false
session_idle_timeout = 0
"""
    results = {item.check_id: item for item in analyze_auth_config("settings.py", content)}
    assert len(results) == 8
    assert {key for key, item in results.items() if item.status == "fail"} == {
        "AUTH-125", "AUTH-126", "AUTH-127", "AUTH-128",
        "AUTH-129", "AUTH-130", "AUTH-131", "AUTH-132",
    }


def test_reasonable_auth_snippet_has_no_detected_patterns():
    content = """JWT_ALGORITHM = "RS256"
JWT_SECRET = os.environ["JWT_SECRET"]
payload = jwt.decode(token, key, algorithms=["RS256"], options={"verify_exp": True})
password_hash = argon2.PasswordHasher().hash(password)
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
session_idle_timeout = 1800
"""
    results = analyze_auth_config("settings.py", content)
    assert all(item.status == "pass" for item in results)


@pytest.mark.parametrize(("filename", "content", "message"), [
    ("notes.txt", "JWT_ALGORITHM='none'", "Supported input"),
    ("settings.py", " ", "must not be empty"),
    ("settings.py", "x" * 200_001, "analysis limit"),
])
def test_auth_analysis_rejects_invalid_input(filename, content, message):
    with pytest.raises(ValueError, match=message):
        analyze_auth_config(filename, content)


def test_auth_analysis_endpoint_is_static():
    response = client.post("/api/v1/auth-analysis", json={
        "filename": "settings.py",
        "content": 'JWT_ALGORITHM = "none"\n',
    })
    assert response.status_code == 200
    assert response.json()["mode"] == "auth_static"
    assert response.json()["executed"] is False
    assert len(response.json()["results"]) == 8
