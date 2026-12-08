from app.scanner import _database_cache_checks


def _by_id(status_code=200, headers=None, has_set_cookie=False, body=""):
    return {
        result.check_id: result
        for result in _database_cache_checks(
            status_code, headers or {}, has_set_cookie, body
        )
    }


def test_cookie_response_with_shared_cache_is_flagged():
    results = _by_id(
        headers={"cache-control": "public, max-age=300"},
        has_set_cookie=True,
    )
    assert results["CACHE-049"].status.value == "fail"
    assert results["CACHE-050"].status.value == "fail"


def test_cookie_response_with_private_no_store_passes_cache_checks():
    results = _by_id(
        headers={"cache-control": "private, no-store"},
        has_set_cookie=True,
    )
    assert results["CACHE-049"].status.value == "pass"
    assert results["CACHE-050"].status.value == "pass"


def test_no_cookie_response_makes_cookie_cache_checks_not_applicable():
    results = _by_id(headers={"cache-control": "public"})
    assert results["CACHE-049"].status.value == "not_applicable"
    assert results["CACHE-050"].status.value == "not_applicable"


def test_database_header_disclosure_is_flagged():
    results = _by_id(headers={"x-db-version": "ExampleDB 9.1"})
    assert results["DB-051"].status.value == "fail"


def test_database_error_signature_is_flagged_only_on_error_response():
    error = _by_id(status_code=500, body="ORA-00942: table or view does not exist")
    success = _by_id(status_code=200, body="ORA-00942: table or view does not exist")
    assert error["DB-052"].status.value == "fail"
    assert success["DB-052"].status.value == "not_applicable"


def test_no_database_disclosure_indicators_pass():
    results = _by_id(status_code=500, headers={"content-type": "text/plain"}, body="Internal error")
    assert results["DB-051"].status.value == "pass"
    assert results["DB-052"].status.value == "pass"
