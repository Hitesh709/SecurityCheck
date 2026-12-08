from app.scanner import _parse_set_cookies


def test_cookie_parser_extracts_attributes_without_values():
    cookies = _parse_set_cookies([
        "session_id=top-secret; Secure; HttpOnly; SameSite=Lax; Path=/",
        "theme=dark; Path=/; SameSite=Strict",
    ])
    assert len(cookies) == 2
    assert cookies[0] == {
        "name": "session_id", "secure": True, "httponly": True,
        "samesite": "lax", "path": "/", "domain": "",
    }
    assert "top-secret" not in repr(cookies)


def test_cookie_parser_handles_host_prefix_attributes():
    cookies = _parse_set_cookies(["__Host-session=secret; Secure; Path=/; HttpOnly"])
    assert cookies[0]["name"] == "__Host-session"
    assert cookies[0]["secure"] is True
    assert cookies[0]["path"] == "/"
    assert cookies[0]["domain"] == ""


def test_cookie_parser_ignores_malformed_header():
    assert _parse_set_cookies(["not a valid cookie header; ;;"]) == []
