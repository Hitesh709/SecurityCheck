from app.scanner import _inspect_file_forms


def _by_id(html: str, page_url: str = "https://example.com/upload"):
    return {result.check_id: result for result in _inspect_file_forms(html, page_url)}


def test_valid_post_multipart_upload_form_passes():
    results = _by_id(
        '<form method="post" enctype="multipart/form-data" action="/upload">'
        '<input type="file" name="document"></form>'
    )
    assert set(results) == {"FILE-045", "FILE-046", "FILE-047", "FILE-048"}
    assert all(result.status.value == "pass" for result in results.values())


def test_file_form_default_get_and_missing_multipart_are_flagged():
    results = _by_id('<form action="/upload"><input type="file"></form>')
    assert results["FILE-045"].status.value == "fail"
    assert results["FILE-046"].status.value == "fail"


def test_http_upload_destination_from_https_page_is_flagged():
    results = _by_id(
        '<form method="post" enctype="multipart/form-data" '
        'action="http://example.com/upload"><input type="file"></form>'
    )
    assert results["FILE-047"].status.value == "fail"


def test_cross_origin_upload_destination_is_flagged():
    results = _by_id(
        '<form method="post" enctype="multipart/form-data" '
        'action="https://uploads.example.net/receive"><input type="file"></form>'
    )
    assert results["FILE-048"].status.value == "fail"


def test_no_file_form_is_not_applicable():
    results = _by_id('<form method="post"><input type="text"></form>')
    assert all(result.status.value == "not_applicable" for result in results.values())
