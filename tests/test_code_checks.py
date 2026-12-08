import pytest
from fastapi.testclient import TestClient

from app.code_checks import analyze_source
from app.main import app

client = TestClient(app)


def test_source_analyzer_returns_all_eight_rules_without_echoing_secrets():
    secret = "sk_test_supersecretvalue"
    results = analyze_source(f'API_KEY = "{secret}"\nrequests.get(url, verify=False)')
    assert len(results) == 8
    assert results[0].check_id == "CODE-053"
    assert results[0].status == "fail"
    assert "line(s): 1" in results[0].evidence
    assert secret not in results[0].evidence
    assert results[1].check_id == "CODE-054"
    assert results[1].status == "fail"


def test_source_analyzer_detects_remaining_patterns():
    source = """
value = eval(user_input)
os.system(command)
subprocess.run(command, shell=True)
pickle.loads(blob)
yaml.load(data)
cursor.execute(f"SELECT * FROM users WHERE id={user_id}")
hashlib.md5(data)
DEBUG = True
"""
    results = {result.check_id: result for result in analyze_source(source)}
    assert results["CODE-055"].status == "fail"
    assert results["CODE-056"].status == "fail"
    assert results["CODE-057"].status == "fail"
    assert results["CODE-058"].status == "fail"
    assert results["CODE-059"].status == "fail"
    assert results["CODE-060"].status == "fail"


def test_source_analyzer_marks_clean_source_as_pass():
    results = analyze_source("def add(a, b):\n    return a + b\n")
    assert all(result.status == "pass" for result in results)


def test_source_analyzer_rejects_oversized_source():
    with pytest.raises(ValueError, match="analysis limit"):
        analyze_source("x" * 200_001)


def test_source_analysis_endpoint():
    response = client.post(
        "/api/v1/source-analysis",
        json={"source": "requests.get(url, verify=False)"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert len(payload["results"]) == 8
    assert payload["results"][1]["check_id"] == "CODE-054"


def test_source_analysis_endpoint_rejects_oversized_source():
    response = client.post(
        "/api/v1/source-analysis",
        json={"source": "x" * 200_001},
    )
    assert response.status_code == 422
