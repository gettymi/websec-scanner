from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_checks_lists_all_modules():
    ids = [c["id"] for c in client.get("/api/checks").json()]
    assert ids == ["tls", "headers", "cookies", "info-leak", "sensitive-files", "email"]


def test_index_page_is_served_with_security_headers():
    response = client.get("/")
    assert response.status_code == 200
    assert "WebSec Scanner" in response.text
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_static_files_are_served():
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_docs_page_has_no_strict_csp():
    response = client.get("/docs")
    assert response.status_code == 200
    assert "content-security-policy" not in response.headers


def test_scan_rejects_private_address():
    response = client.post("/api/scan", json={"url": "http://127.0.0.1/"})
    assert response.status_code == 400
    assert "zablokowane" in response.json()["detail"]


def test_scan_rejects_bad_scheme():
    response = client.post("/api/scan", json={"url": "ftp://example.com"})
    assert response.status_code == 400


def test_scan_requires_url():
    assert client.post("/api/scan", json={}).status_code == 422
