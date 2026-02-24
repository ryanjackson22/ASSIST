from abc import ABC, abstractmethod


class Enricher(ABC):
    name: str = "base"

    @abstractmethod
    def enrich(self, ioc_value: str, ioc_type: str) -> dict:
        """Query an external service and return enrichment data as a dict."""
        raise NotImplementedError
