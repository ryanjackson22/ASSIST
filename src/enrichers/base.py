from abc import ABC, abstractmethod


class EnricherConfigError(Exception):
    """Raised when an enricher is missing required configuration (e.g. API keys)."""


class Enricher(ABC):
    name: str = "base"

    @abstractmethod
    def enrich(self, ioc_value: str, ioc_type: str) -> dict:
        """Query an external service and return enrichment data as a dict."""
        raise NotImplementedError
