from fastapi.testclient import TestClient
from api.main import app

client = TestClient(app)


def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_official_domain_scores_low_risk():
    resp = client.post("/analyze", json={"url": "https://srmist.edu.in"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "low_risk"
    assert body["risk_score"] == 0


def test_leetspeak_spoof_scores_suspicious_or_higher():
    target = "https://" + "sb1-kyc-update" + ".invalid"
    resp = client.post("/analyze", json={"url": target})
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_score"] >= 25
    assert any("sbi" in r for r in body["reasons"])
