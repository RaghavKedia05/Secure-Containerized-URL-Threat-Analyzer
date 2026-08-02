import asyncio
from dataclasses import dataclass

import httpx

from app.core.config import settings


class VirusTotalError(RuntimeError):
    pass


class VirusTotalRateLimited(VirusTotalError):
    pass


@dataclass(frozen=True)
class VirusTotalResult:
    analysis_id: str
    stats: dict[str, int]
    vendor_results: list[dict[str, str | None]]


class VirusTotalClient:
    """Queries VirusTotal only. It never connects to the submitted URL."""

    def __init__(self) -> None:
        self.base_url = settings.virustotal_base_url.rstrip("/")
        self.headers = {"x-apikey": settings.virustotal_api_key, "Accept": "application/json"}

    async def analyze(self, url: str) -> VirusTotalResult:
        if not settings.virustotal_api_key:
            raise VirusTotalError("Threat intelligence provider is not configured")
        timeout = httpx.Timeout(15.0, connect=5.0)
        async with httpx.AsyncClient(base_url=self.base_url, headers=self.headers, timeout=timeout) as client:
            response = await self._request(client, "POST", "/urls", data={"url": url})
            analysis_id = str(response.json().get("data", {}).get("id", ""))
            if not analysis_id:
                raise VirusTotalError("Threat intelligence provider returned an invalid response")
            for _ in range(settings.virustotal_max_polls):
                result = await self._request(client, "GET", f"/analyses/{analysis_id}")
                attributes = result.json().get("data", {}).get("attributes", {})
                if attributes.get("status") == "completed":
                    return self._parse_result(analysis_id, attributes)
                await asyncio.sleep(settings.virustotal_poll_interval_seconds)
        raise VirusTotalError("Threat intelligence analysis timed out")

    async def _request(self, client: httpx.AsyncClient, method: str, path: str, **kwargs) -> httpx.Response:
        try:
            response = await client.request(method, path, **kwargs)
        except httpx.RequestError as exc:
            raise VirusTotalError("Threat intelligence provider is unavailable") from exc
        if response.status_code == 429:
            raise VirusTotalRateLimited("Threat intelligence rate limit exceeded")
        if response.status_code >= 400:
            raise VirusTotalError("Threat intelligence provider rejected the request")
        return response

    @staticmethod
    def _parse_result(analysis_id: str, attributes: dict[str, object]) -> VirusTotalResult:
        raw_stats = attributes.get("stats", {})
        stats = {key: int(raw_stats.get(key, 0)) for key in ("malicious", "suspicious", "harmless", "undetected")}
        raw_results = attributes.get("results", {})
        vendors = [
            {"vendor": str(name), "category": str(value.get("category", "undetected")), "result": value.get("result")}
            for name, value in raw_results.items()
            if isinstance(value, dict)
        ]
        vendors.sort(key=lambda item: (item["category"] not in {"malicious", "suspicious"}, item["vendor"].lower()))
        return VirusTotalResult(analysis_id=analysis_id, stats=stats, vendor_results=vendors)


def get_virustotal_client() -> VirusTotalClient:
    return VirusTotalClient()

