from app.scanner import _inspect_password_forms


def test_password_form_get_default_is_flagged():
    results = _inspect_password_forms(
        '<form><input type="password" name="password"></form>',
        "https://example.com/login",
    )
    by_id = {result.check_id: result for result in results}
    assert by_id["INP-042"].status.value == "fail"
    assert by_id["INP-043"].status.value == "pass"


def test_password_form_http_destination_is_flagged():
    results = _inspect_password_forms(
        '<form method="post" action="http://example.net/login">'
        '<input type="password"></form>',
        "https://example.com/login",
    )
    by_id = {result.check_id: result for result in results}
    assert by_id["INP-043"].status.value == "fail"
    assert by_id["INP-044"].status.value == "fail"


def test_same_host_relative_password_form_is_not_flagged():
    results = _inspect_password_forms(
        '<form method="post" action="/session"><input type="password"></form>',
        "https://example.com/login",
    )
    by_id = {result.check_id: result for result in results}
    assert by_id["INP-042"].status.value == "pass"
    assert by_id["INP-043"].status.value == "pass"
    assert by_id["INP-044"].status.value == "pass"


def test_no_password_form_is_not_applicable():
    results = _inspect_password_forms("<form><input type='text'></form>", "https://example.com")
    assert all(result.status.value == "not_applicable" for result in results)
