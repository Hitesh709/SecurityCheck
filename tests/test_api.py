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
    assert payload["summary"]["implemented"] == len(payload["checks"]) == 129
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
        "content": """audit_logging=false\nsecurity_alerts_enabled=false\n""",
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "operations_static"
    assert payload["executed"] is False
    assert len(payload["results"]) == 8
    assert {item["check_id"] for item in payload["results"] if item["status"] == "fail"} == {"OPS-096", "OPS-097"}



def test_email_dns_analysis_endpoint_returns_static_results():
    dns_records = """example.com IN MX 10 mail.example.com
example.com IN TXT "v=spf1 -all"
_dmarc.example.com IN TXT "v=DMARC1; p=reject"
s1._domainkey.example.com IN TXT "v=DKIM1; p=rsa"
"""
    response = client.post("/api/v1/email-dns-analysis", json={
        "domain": "example.com",
        "dns_records": dns_records,
        "email_headers": "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass",
    })
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "email_dns_static"
    assert payload["executed"] is False
    assert len(payload["results"]) == 8
