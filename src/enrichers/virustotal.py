import time
import logging
import requests

from config import config
from retry import request_with_retry
from .base import Enricher, EnricherConfigError

logger = logging.getLogger(__name__)


class VirusTotalEnricher(Enricher):
    name = "virustotal"

    def __init__(self):
        api_key = config.vt_api_key
        if not api_key:
            raise EnricherConfigError("VT_API_KEY environment variable not set")
        self._headers = {"x-apikey": api_key}
        self._remaining: int | None = None
        self._reset_time: float = 0.0

    def enrich(self, ioc_value: str, ioc_type: str) -> dict:
        url = self._endpoint(ioc_value, ioc_type)
        if not url:
            return {"skipped": True, "reason": f"unsupported type: {ioc_type}"}

        if self._is_rate_limited():
            logger.info("VT quota exhausted, deferring (resets at %s)", self._reset_time)
            return self._build_deferred(ioc_value, ioc_type)

        try:
            resp = request_with_retry(requests.get, url, headers=self._headers, timeout=config.vt_timeout)
        except requests.ConnectionError:
            return {"error": "connection_failed", "message": "Could not reach VirusTotal API", "retryable": True}
        except requests.Timeout:
            return {"error": "timeout", "message": "VirusTotal API request timed out", "retryable": True}

        self._update_rate_limit_state(resp)

        if resp.status_code == 404:
            return {"found": False}

        if resp.status_code == 429:
            if resp.headers.get("x-ratelimit-reset") is None:
                self._reset_time = time.time() + config.vt_rate_limit_fallback_seconds
            self._remaining = 0
            logger.info("VT returned 429, deferring (resets at %s)", self._reset_time)
            return self._build_deferred(ioc_value, ioc_type)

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

    def _is_rate_limited(self) -> bool:
        return self._remaining == 0 and time.time() < self._reset_time

    def _build_deferred(self, ioc_value: str, ioc_type: str) -> dict:
        return {
            "deferred": True,
            "retry_after": self._reset_time,
            "ioc_value": ioc_value,
            "ioc_type": ioc_type,
        }

    def _update_rate_limit_state(self, resp: requests.Response) -> None:
        remaining = resp.headers.get("x-ratelimit-remaining")
        reset_ts = resp.headers.get("x-ratelimit-reset")
        if remaining is not None:
            self._remaining = int(remaining)
        if reset_ts is not None:
            self._reset_time = float(reset_ts)

    def _endpoint(self, value: str, ioc_type: str) -> str | None:
        base = config.vt_base_url
        return {
            "ip":     f"{base}/ip_addresses/{value}",
            "domain": f"{base}/domains/{value}",
            "md5":    f"{base}/files/{value}",
            "sha256": f"{base}/files/{value}",
        }.get(ioc_type)
