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
    assert payload["summary"]["implemented"] == 97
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


def test_mobile_analysis_endpoint_returns_static_results():
    manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
      <application android:debuggable="true" />
    </manifest>"""
    response = client.post("/api/v1/mobile-analysis", json={
        "filename": "AndroidManifest.xml",
        "content": manifest,
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "mobile_static"
    assert payload["executed"] is False
    assert len(payload["results"]) == 8



def test_privacy_analysis_endpoint_redacts_detected_values():
    response = client.post("/api/v1/privacy-analysis", json={
        "content": "Contact jane.doe@example.com\nPAN ABCDE1234F",
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "privacy_static"
    assert payload["executed"] is False
    assert len(payload["results"]) == 8
    assert "jane.doe" not in response.text
    assert "ABCDE1234F" not in response.text



def test_operations_analysis_endpoint_returns_static_results():
    response = client.post("/api/v1/operations-analysis", json={
        "content": "audit_logging=false\\nsecurity_alerts_enabled=false\\n",
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "operations_static"
    assert payload["executed"] is False
    assert len(payload["results"]) == 8
    assert {item["check_id"] for item in payload["results"] if item["status"] == "fail"} == {"OPS-096", "OPS-097"}
