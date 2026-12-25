import pytest

from app.input_validation_checks import analyze_input_validation_config
from app.models import CheckStatus


def test_detects_sql_shell_and_html_sink_patterns():
    text = "query = 'SELECT * FROM users ' + request.args['id']\nos.system(user_input)\nelement.innerHTML = input\n"
    found = {x.check_id: x for x in analyze_input_validation_config("app.py", text)}
    assert found["INPUT-181"].status == CheckStatus.FAIL
    assert found["INPUT-182"].status == CheckStatus.FAIL
    assert found["INPUT-183"].status == CheckStatus.FAIL


def test_detects_unsafe_deserialization_and_file_metadata():
    text = "pickle.loads(data)\nif filename.endswith('.png'): accept_file()\n"
    found = {x.check_id: x for x in analyze_input_validation_config("app.py", text)}
    assert found["INPUT-185"].status == CheckStatus.FAIL
    assert found["INPUT-188"].status == CheckStatus.FAIL


def test_safe_sample_and_bounds():
    assert len(analyze_input_validation_config("app.py", "cursor.execute('SELECT * FROM users WHERE id = ?', [user_id])")) == 8
    with pytest.raises(ValueError): analyze_input_validation_config("image.png", "x")
    with pytest.raises(ValueError): analyze_input_validation_config("app.py", ("x" * 200001))
