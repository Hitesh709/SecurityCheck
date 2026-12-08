from app.scanner import _authorization_surface_checks


def test_401_without_challenge_is_flagged():
    results = _authorization_surface_checks(401, {"cache-control": "no-store"})
    by_id = {result.check_id: result for result in results}
    assert by_id["AUTHZ-037"].status.value == "pass"
    assert by_id["AUTHZ-038"].status.value == "fail"


def test_publicly_cached_denial_response_is_flagged():
    results = _authorization_surface_checks(403, {"cache-control": "public, max-age=60"})
    by_id = {result.check_id: result for result in results}
    assert by_id["AUTHZ-039"].status.value == "fail"


def test_public_auth_context_without_vary_is_flagged():
    results = _authorization_surface_checks(200, {
        "cache-control": "public, max-age=60",
        "www-authenticate": "Bearer",
    })
    by_id = {result.check_id: result for result in results}
    assert by_id["AUTHZ-040"].status.value == "fail"


def test_safe_vary_directives_avoid_cache_mismatch_flag():
    results = _authorization_surface_checks(200, {
        "cache-control": "public, max-age=60",
        "set-cookie": "session=redacted",
        "vary": "Cookie",
    })
    by_id = {result.check_id: result for result in results}
    assert by_id["AUTHZ-040"].status.value == "pass"


def test_risky_advertised_method_is_flagged():
    results = _authorization_surface_checks(200, {"allow": "GET, TRACE"})
    by_id = {result.check_id: result for result in results}
    assert by_id["AUTHZ-041"].status.value == "fail"
