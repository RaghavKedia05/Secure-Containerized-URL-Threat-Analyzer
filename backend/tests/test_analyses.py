from app.core.security import hash_password
from app.db.models import User, UserRole
from app.main import app
from app.services.virustotal import (
    VirusTotalError,
    VirusTotalRateLimited,
    VirusTotalResult,
    get_virustotal_client,
)


class SuccessfulVirusTotal:
    calls = 0

    async def analyze(self, url):
        self.calls += 1
        assert url == "https://example.com/path"
        return VirusTotalResult(
            analysis_id="analysis-123",
            stats={"malicious": 2, "suspicious": 1, "harmless": 70, "undetected": 7},
            vendor_results=[
                {"vendor": "Security Vendor", "category": "malicious", "result": "phishing"},
                {"vendor": "Clean Vendor", "category": "harmless", "result": "clean"},
            ],
        )


def test_analysis_and_duplicate_cache(client, analyst_headers):
    provider = SuccessfulVirusTotal()
    app.dependency_overrides[get_virustotal_client] = lambda: provider
    try:
        first = client.post("/api/v1/analyses", json={"url": "HTTPS://Example.COM:443/path#ignored"}, headers=analyst_headers)
        assert first.status_code == 201
        assert first.json()["classification"] == "Malicious"
        assert first.json()["normalized_url"] == "https://example.com/path"
        assert first.json()["cached"] is False
        second = client.post("/api/v1/analyses", json={"url": "https://example.com/path"}, headers=analyst_headers)
        assert second.status_code == 201
        assert second.json()["id"] == first.json()["id"]
        assert second.json()["cached"] is True
        assert provider.calls == 1

        history = client.get("/api/v1/analyses?classification=malicious&search=example", headers=analyst_headers)
        assert history.status_code == 200
        assert history.json()["total"] == 1
        assert len(history.json()["items"][0]["vendor_results"]) == 2
    finally:
        app.dependency_overrides.pop(get_virustotal_client, None)


def test_analysis_requires_authentication_and_valid_url(client, analyst_headers):
    assert client.post("/api/v1/analyses", json={"url": "https://example.com"}).status_code == 401
    assert client.post("/api/v1/analyses", json={"url": "file:///etc/passwd"}, headers=analyst_headers).status_code == 422


def test_provider_failure_and_rate_limit(client, analyst_headers):
    class Failed:
        async def analyze(self, url):
            raise VirusTotalError("Threat intelligence provider is unavailable")

    app.dependency_overrides[get_virustotal_client] = Failed
    assert client.post("/api/v1/analyses", json={"url": "https://example.net"}, headers=analyst_headers).status_code == 502

    class Limited:
        async def analyze(self, url):
            raise VirusTotalRateLimited("limited")

    app.dependency_overrides[get_virustotal_client] = Limited
    response = client.post("/api/v1/analyses", json={"url": "https://example.org"}, headers=analyst_headers)
    assert response.status_code == 429
    assert response.headers["retry-after"] == "60"
    app.dependency_overrides.pop(get_virustotal_client, None)


def test_admin_history_is_role_protected(client, analyst_headers, db_session):
    assert client.get("/api/v1/admin/analyses", headers=analyst_headers).status_code == 403
    db_session.add(User(email="admin@example.com", password_hash=hash_password("StrongPassword!123"), role=UserRole.admin))
    db_session.commit()
    login = client.post("/api/v1/auth/login", json={"email": "admin@example.com", "password": "StrongPassword!123"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    response = client.get("/api/v1/admin/analyses", headers=headers)
    assert response.status_code == 200
    assert "items" in response.json()

