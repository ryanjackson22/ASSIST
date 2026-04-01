import os
import requests
from .base import Enricher, EnricherConfigError


class VirusTotalEnricher(Enricher):
    name = "virustotal"
    _BASE = "https://www.virustotal.com/api/v3"

    def __init__(self):
        api_key = os.getenv("VT_API_KEY")
        if not api_key:
            raise EnricherConfigError("VT_API_KEY environment variable not set")
        self._headers = {"x-apikey": api_key}

    def enrich(self, ioc_value: str, ioc_type: str) -> dict:
        url = self._endpoint(ioc_value, ioc_type)
        if not url:
            return {"skipped": True, "reason": f"unsupported type: {ioc_type}"}

        resp = requests.get(url, headers=self._headers, timeout=10)
        if resp.status_code == 404:
            return {"found": False}
        resp.raise_for_status()

        stats = (
            resp.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        return {
            "found": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        }

    def _endpoint(self, value: str, ioc_type: str) -> str | None:
        return {
            "ip":     f"{self._BASE}/ip_addresses/{value}",
            "domain": f"{self._BASE}/domains/{value}",
            "md5":    f"{self._BASE}/files/{value}",
            "sha256": f"{self._BASE}/files/{value}",
        }.get(ioc_type)
