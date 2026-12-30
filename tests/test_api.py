from fastapi.testclient import TestClient
from scamlens.api import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_analyze_explains_result():
    response = client.post("/api/v1/analyze", json={"url": "http://example.com"})
    assert response.status_code == 200
    assert response.json()["signals"][0]["code"] == "plain_http"
    assert response.json()["disclaimer"]


def test_invalid_url_returns_422():
    response = client.post("/api/v1/analyze", json={"url": "ftp://example.com"})
    assert response.status_code == 422
