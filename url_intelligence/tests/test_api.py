from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_read_root():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"message": "URL Intelligence Extractor is running. Send POST requests to /analyze."}

def test_analyze_url_clean():
    response = client.post("/analyze", json={"url": "http://google.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["url"] == "http://google.com"
    assert data["verdict"] == "Safe"
    assert data["features"]["domain"] == "google"

def test_analyze_url_suspicious_ip():
    response = client.post("/analyze", json={"url": "http://192.168.1.1/login"})
    assert response.status_code == 200
    data = response.json()
    assert data["features"]["is_ip_address"] == True
    # Should be at least suspicious because of IP
    assert data["risk_score"] >= 30

def test_analyze_url_keywords():
    response = client.post("/analyze", json={"url": "http://secure-login-paypal.com"})
    assert response.status_code == 200
    data = response.json()
    assert "paypal" in data["features"]["suspicious_keywords"]
    assert data["features"]["has_suspicious_keywords"] == True
