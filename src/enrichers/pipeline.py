from typing import List, Tuple
from .base import Enricher


class EnrichmentPipeline:
    def __init__(self, enrichers: List[Enricher]):
        self.enrichers = enrichers

    def run(self, iocs: List[Tuple[str, str]]) -> dict:
        """
        Run every registered enricher against each IOC.

        Returns:
            {
                "<ioc_value>": {
                    "type": "<ioc_type>",
                    "<enricher_name>": { ... enricher result ... },
                    ...
                },
                ...
            }
        """
        results = {}
        for ioc_value, ioc_type in iocs:
            results[ioc_value] = {"type": ioc_type}
            for enricher in self.enrichers:
                try:
                    results[ioc_value][enricher.name] = enricher.enrich(ioc_value, ioc_type)
                except Exception as e:
                    results[ioc_value][enricher.name] = {"error": str(e)}
        return results
