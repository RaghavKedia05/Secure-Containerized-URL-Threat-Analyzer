import asyncio

import httpx
import pytest

from app.core.config import settings
from app.services import virustotal
from app.services.virustotal import VirusTotalClient, VirusTotalError, VirusTotalRateLimited

COMPLETED = {
    "status": "completed",
    "stats": {"malicious": 1, "suspicious": 0, "harmless": 1, "undetected": 0, "timeout": 3},
    "results": {
        "Clean Vendor": {"category": "harmless", "result": "clean"},
        "Alert Vendor": {"category": "malicious", "result": "phishing"},
    },
}


@pytest.fixture
def analyze(monkeypatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "test-key")
    monkeypatch.setattr(settings, "virustotal_poll_interval_seconds", 0)
    monkeypatch.setattr(settings, "virustotal_max_polls", 3)
    real_client = httpx.AsyncClient

    def run(handler):
        monkeypatch.setattr(
            virustotal.httpx, "AsyncClient", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs)
        )
        return asyncio.run(VirusTotalClient().analyze("https://target.example/"))

    return run


def reply(attributes):
    return httpx.Response(200, json={"data": {"id": "abc", "attributes": attributes}})


def test_polls_until_complete_and_only_contacts_virustotal(analyze):
    requests = []

    def handler(request):
        requests.append(request)
        return reply(COMPLETED if len(requests) == 3 else {"status": "queued"})

    result = analyze(handler)
    assert result.stats == {"malicious": 1, "suspicious": 0, "harmless": 1, "undetected": 0}
    assert [item["vendor"] for item in result.vendor_results] == ["Alert Vendor", "Clean Vendor"]
    assert {request.url.host for request in requests} == {"www.virustotal.com"}
    assert all(request.headers["x-apikey"] == "test-key" for request in requests)


def test_gives_up_when_analysis_never_completes(analyze):
    with pytest.raises(VirusTotalError, match="timed out"):
        analyze(lambda request: reply({"status": "queued"}))


@pytest.mark.parametrize(("status", "error"), [(429, VirusTotalRateLimited), (401, VirusTotalError), (500, VirusTotalError)])
def test_provider_errors_are_translated(analyze, status, error):
    with pytest.raises(error):
        analyze(lambda request: httpx.Response(status))


def test_network_failure_is_reported(analyze):
    def handler(request):
        raise httpx.ConnectError("down", request=request)

    with pytest.raises(VirusTotalError, match="unavailable"):
        analyze(handler)


def test_missing_api_key_is_reported(analyze, monkeypatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    with pytest.raises(VirusTotalError, match="not configured"):
        analyze(lambda request: reply(COMPLETED))
