import json

import pytest
from fastapi.testclient import TestClient

from app.dependency_checks import analyze_manifest
from app.main import app

client = TestClient(app)


def test_python_requirements_patterns():
    content = """
requests
django>=4.0
git+https://example.invalid/team/private-lib.git
-e ./local-package
--index-url http://packages.example.invalid/simple
"""
    results = {item.check_id: item for item in analyze_manifest("requirements.txt", content)}
    for check_id in ("DEP-061", "DEP-062", "DEP-063", "DEP-064", "DEP-065"):
        assert results[check_id].status == "fail"
    assert results["DEP-066"].status == "not_applicable"


def test_package_json_patterns():
    content = json.dumps({
        "dependencies": {"alpha": "*", "beta": "latest", "gamma": "git+https://example.invalid/gamma.git"},
        "scripts": {"postinstall": "node setup.js"},
    })
    results = {item.check_id: item for item in analyze_manifest("package.json", content)}
    for check_id in ("DEP-066", "DEP-067", "DEP-068"):
        assert results[check_id].status == "fail"
    assert results["DEP-061"].status == "not_applicable"


def test_clean_manifests_have_no_findings():
    python_results = analyze_manifest("requirements.txt", "requests==2.32.3\n")
    npm_results = analyze_manifest("package.json", '{"dependencies":{"alpha":"1.2.3"}}')
    assert all(item.status in {"pass", "not_applicable"} for item in python_results + npm_results)


def test_invalid_or_unsupported_manifest_rejected():
    with pytest.raises(ValueError, match="Invalid package.json"):
        analyze_manifest("package.json", "{")
    with pytest.raises(ValueError, match="Supported manifests"):
        analyze_manifest("Cargo.toml", "[dependencies]")


def test_manifest_size_limit():
    with pytest.raises(ValueError, match="analysis limit"):
        analyze_manifest("requirements.txt", "x" * 200_001)


def test_dependency_analysis_endpoint():
    response = client.post("/api/v1/dependency-analysis", json={
        "filename": "package.json",
        "content": '{"dependencies":{"alpha":"*"}}',
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["executed"] is False
    assert len(payload["results"]) == 8
    assert payload["results"][5]["check_id"] == "DEP-066"
    assert payload["results"][5]["status"] == "fail"


def test_dependency_analysis_rejects_oversized_manifest():
    response = client.post("/api/v1/dependency-analysis", json={
        "filename": "requirements.txt",
        "content": "x" * 200_001,
    })
    assert response.status_code == 422
