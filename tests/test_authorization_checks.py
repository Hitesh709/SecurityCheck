import pytest

from app.authorization_checks import analyze_authorization_config
from app.models import CheckStatus



def test_detects_client_role_and_unscoped_object_reference():
    source = "role = request.json.get('role')\nuser = User.objects.get(id=request.args['user_id'])\n"
    results = {r.check_id: r for r in analyze_authorization_config("app.py", source)}
    assert results["AUTHZ-136"].status == CheckStatus.FAIL
    assert results["AUTHZ-134"].status == CheckStatus.FAIL
    assert results["AUTHZ-135"].status == CheckStatus.FAIL

def test_scoped_query_and_role_guard():
    source = "user = User.objects.get(id=user_id, owner_id=current_user.id)\nrequire_role('admin')\n"
    assert len(analyze_authorization_config("app.py", source)) == 8

def test_input_validation():
    with pytest.raises(ValueError): analyze_authorization_config("image.png", "x")
    with pytest.raises(ValueError): analyze_authorization_config("app.py", "x" * 200001)
