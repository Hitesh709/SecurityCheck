import pytest
from fastapi.testclient import TestClient

from app.cloud_checks import analyze_cloud_config
from app.main import app

client = TestClient(app)


def test_dockerfile_checks():
    source = """
FROM python:latest
ARG API_TOKEN=placeholder-secret
RUN echo build
"""
    results = {item.check_id: item for item in analyze_cloud_config("Dockerfile", source)}
    assert results["CLOUD-070"].status == "fail"
    assert results["CLOUD-071"].status == "fail"
    assert results["CLOUD-072"].status == "fail"
    assert results["CLOUD-073"].status == "not_applicable"


def test_terraform_world_open_ingress():
    source = 'cidr_blocks = ["0.0.0.0/0"]\n'
    results = {item.check_id: item for item in analyze_cloud_config("network.tf", source)}
    assert results["CLOUD-073"].status == "fail"


def test_kubernetes_security_patterns():
    source = """
securityContext:
  privileged: true
  runAsNonRoot: false
volumes:
  - name: host
    hostPath:
      path: /var/run
"""
    results = {item.check_id: item for item in analyze_cloud_config("deployment.yaml", source)}
    assert results["CLOUD-074"].status == "fail"
    assert results["CLOUD-075"].status == "fail"
    assert results["CLOUD-076"].status == "fail"


def test_clean_configs_and_unsupported_files():
    docker = analyze_cloud_config("Dockerfile", "FROM python:3.12\nUSER 10001\n")
    assert all(item.status in {"pass", "not_applicable"} for item in docker)
    with pytest.raises(ValueError, match="Supported files"):
        analyze_cloud_config("package.json", "{}")


def test_config_size_limit():
    with pytest.raises(ValueError, match="analysis limit"):
        analyze_cloud_config("Dockerfile", "x" * 200_001)


def test_cloud_analysis_endpoint():
    response = client.post("/api/v1/cloud-analysis", json={
        "filename": "Dockerfile",
        "content": "FROM alpine:latest\n",
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["executed"] is False
    assert len(payload["results"]) == 8
    assert payload["results"][2]["check_id"] == "CLOUD-071"
    assert payload["results"][2]["status"] == "fail"


def test_cloud_analysis_rejects_oversized_config():
    response = client.post("/api/v1/cloud-analysis", json={
        "filename": "Dockerfile",
        "content": "x" * 200_001,
    })
    assert response.status_code == 422
