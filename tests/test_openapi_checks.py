import json

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.openapi_checks import analyze_openapi_spec

client = TestClient(app)


def test_openapi_detects_eight_security_issues():
    spec = {
        "openapi": "3.0.3",
        "servers": [{"url": "http://api.example.test"}],
        
        "components": {"securitySchemes": {
            "basicAuth": {"type": "http", "scheme": "basic"},
            "queryKey": {"type": "apiKey", "in": "query", "name": "key"},
        }},
        "paths": {
            "/admin/users": {"get": {"security": [{"missingScheme": []}], "responses": {"200": {"description": "ok"}}}},
            "/admin/audit": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}},
            "/public/status": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}},
        },
    }
    results = {item.check_id: item for item in analyze_openapi_spec("openapi.json", json.dumps(spec))}
    assert len(results) == 8
    assert {key for key, item in results.items() if item.status == "fail"} == {
        "API-118", "API-119", "API-120", "API-121", "API-122", "API-123", "API-124",
    }


def test_secure_openapi_yaml_has_no_detected_patterns():
    spec = """openapi: 3.0.3
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
servers:
  - url: https://api.example.test
paths:
  /orders:
    get:
      responses:
        '200':
          description: ok
"""
    results = analyze_openapi_spec("openapi.yaml", spec)
    assert all(item.status == "pass" for item in results)


@pytest.mark.parametrize(("filename", "content", "message"), [
    ("openapi.txt", "{}", "Supported files"),
    ("openapi.json", "{bad", "not valid"),
    ("openapi.yaml", "paths: {}", "OpenAPI 3.x"),
    ("openapi.yaml", " ", "must not be empty"),
])
def test_openapi_rejects_invalid_input(filename, content, message):
    with pytest.raises(ValueError, match=message):
        analyze_openapi_spec(filename, content)


def test_openapi_analysis_endpoint():
    response = client.post("/api/v1/openapi-analysis", json={
        "filename": "openapi.yaml",
        "content": "openapi: 3.0.3\npaths: {}\n",
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "openapi_static"
    assert payload["executed"] is False
    assert len(payload["results"]) == 8


def test_openapi_analysis_rejects_oversized_input():
    response = client.post("/api/v1/openapi-analysis", json={
        "filename": "openapi.yaml",
        "content": "x" * 200_001,
    })
    assert response.status_code == 422
