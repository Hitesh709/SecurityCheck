import pytest
from fastapi.testclient import TestClient

from app.ci_cd_checks import analyze_ci_cd_workflow
from app.main import app

client = TestClient(app)


def test_workflow_detects_eight_pipeline_risks():
    content = """name: CI
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: true
      - run: echo ${{ secrets.API_TOKEN }}
      - run: echo ${{ github.event.issue.title }}
      - run: printf "$DEPLOY_TOKEN"
"""
    results = {item.check_id: item for item in analyze_ci_cd_workflow(".github/workflows/ci.yml", content)}
    assert len(results) == 8
    assert {key for key, item in results.items() if item.status == "fail"} == {
        "CICD-109", "CICD-110", "CICD-111", "CICD-112",
        "CICD-113", "CICD-114", "CICD-115", "CICD-116",
    }


def test_sha_pinned_minimal_workflow_passes():
    content = """name: CI
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          persist-credentials: false
      - run: pytest -q
"""
    results = analyze_ci_cd_workflow(".github/workflows/test.yaml", content)
    assert all(item.status == "pass" for item in results)


def test_rejects_non_workflow_path_and_oversized_content():
    with pytest.raises(ValueError, match="Supported input"):
        analyze_ci_cd_workflow("deployment.yaml", "name: test")
    with pytest.raises(ValueError, match="analysis limit"):
        analyze_ci_cd_workflow(".github/workflows/ci.yml", "x" * 200_001)


def test_ci_cd_endpoint_is_static():
    response = client.post("/api/v1/ci-cd-analysis", json={
        "filename": ".github/workflows/ci.yml",
        "content": "name: CI\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n",
    })
    assert response.status_code == 200
    assert response.json()["executed"] is False
    assert len(response.json()["results"]) == 8
