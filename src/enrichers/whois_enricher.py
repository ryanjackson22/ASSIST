import requests
import whois

from config import config
from retry import request_with_retry, retry_call
from .base import Enricher


class WhoIsEnricher(Enricher):
    name = "whois"

    def enrich(self, ioc_value: str, ioc_type: str) -> dict:
        if ioc_type == "ip":
            return self._ip_rdap(ioc_value)
        if ioc_type == "domain":
            return self._domain_whois(ioc_value)
        return {"skipped": True, "reason": f"not applicable for type: {ioc_type}"}

    def _ip_rdap(self, ip: str) -> dict:
        try:
            resp = request_with_retry(
                requests.get,
                f"{config.rdap_base_url}/{ip}",
                headers={"Accept": "application/rdap+json"},
                timeout=config.whois_timeout,
            )
        except (requests.ConnectionError, requests.Timeout) as e:
            return {"error": f"rdap_unreachable: {type(e).__name__}", "retryable": True}

        if resp.status_code != 200:
            return {"error": f"RDAP returned HTTP {resp.status_code}"}

        data = resp.json()
        return {
            "network_name": data.get("name", "N/A"),
            "country": data.get("country", "N/A"),
            "org": self._rdap_org(data.get("entities", [])),
        }

    def _rdap_org(self, entities: list) -> str:
        """Extract the fn (full name) from the first RDAP entity vCard."""
        for entity in entities:
            vcard_props = entity.get("vcardArray", [None, []])[1]
            for prop in vcard_props:
                if prop[0] == "fn":
                    return prop[3]
        return "N/A"

    def _domain_whois(self, domain: str) -> dict:
        try:
            w = retry_call(whois.whois, domain)
            return {
                "registrar": w.registrar or "N/A",
                "creation_date": str(w.creation_date) if w.creation_date else "N/A",
                "country": w.country or "N/A",
                "org": w.org or "N/A",
            }
        except Exception as e:
            return {"error": str(e), "retryable": True}
