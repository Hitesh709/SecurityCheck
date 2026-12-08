from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_catalogue_reports_actual_implemented_count():
    response = client.get("/api/v1/catalogue")
    assert response.status_code == 200
    payload = response.json()
    assert payload["summary"]["implemented"] == 73
    assert payload["summary"]["target"] == 1400
    assert all(check["implemented"] for check in payload["checks"])


def test_asset_requires_explicit_authorization():
    response = client.post("/api/v1/assets", json={
        "name": "my app",
        "url": "https://example.com",
        "authorization_confirmed": False,
        "authorization_reference": "my organization owns it",
    })
    assert response.status_code == 400
