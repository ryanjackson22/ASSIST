# WHOIS / RDAP Enricher

## Overview

The WHOIS/RDAP enricher (`src/enrichers/whois_enricher.py`) resolves ownership and registration information for IP addresses and domains. It uses two distinct lookup strategies depending on the IOC type:

- **IP addresses** are queried via the ARIN RDAP REST API.
- **Domains** are queried via traditional WHOIS using the `python-whois` library.

Any other IOC type is skipped with a reason message.

## How It Works

`WhoIsEnricher` extends the `Enricher` abstract base class defined in `src/enrichers/base.py`. The base class requires every enricher to implement an `enrich(ioc_value, ioc_type) -> dict` method.

When `enrich()` is called:

1. If `ioc_type` is `"ip"`, the enricher sends an HTTP GET to `https://rdap.arin.net/registry/ip/{ip}` with an `application/rdap+json` Accept header. It parses the JSON response to extract the network name, country, and organization (pulled from the first vCard entity's `fn` field).
2. If `ioc_type` is `"domain"`, the enricher calls `whois.whois(domain)` and extracts the registrar, creation date, country, and organization.
3. For any other `ioc_type`, it returns `{"skipped": True, "reason": "not applicable for type: <type>"}`.

Errors in either path are caught and returned as `{"error": "<message>"}`.

## Key Classes and Functions

### `WhoIsEnricher`

| Attribute / Method | Description |
|---|---|
| `name` | `"whois"` -- identifier used by the enrichment pipeline. |
| `_RDAP` | Base URL for ARIN RDAP queries (`https://rdap.arin.net/registry/ip`). |
| `enrich(ioc_value, ioc_type)` | Entry point. Routes to the appropriate lookup method based on IOC type. |
| `_ip_rdap(ip)` | Performs an RDAP lookup for an IP address. Returns network name, country, and org. |
| `_rdap_org(entities)` | Helper that walks RDAP entity vCard arrays to extract the organization's full name (`fn` property). |
| `_domain_whois(domain)` | Performs a WHOIS lookup for a domain. Returns registrar, creation date, country, and org. |

## Inputs and Outputs

### Inputs

| Parameter | Type | Description |
|---|---|---|
| `ioc_value` | `str` | The indicator value (e.g., `"8.8.8.8"` or `"example.com"`). |
| `ioc_type` | `str` | The indicator type. Supported values: `"ip"`, `"domain"`. |

### Outputs

All methods return a `dict`.

**IP lookup (success):**
```json
{
  "network_name": "GOOGLE",
  "country": "US",
  "org": "Google LLC"
}
```

**Domain lookup (success):**
```json
{
  "registrar": "MarkMonitor, Inc.",
  "creation_date": "1997-09-15 04:00:00",
  "country": "US",
  "org": "Google LLC"
}
```

**Unsupported IOC type:**
```json
{
  "skipped": true,
  "reason": "not applicable for type: hash"
}
```

**Error:**
```json
{
  "error": "RDAP returned HTTP 404"
}
```

## Configuration

No API keys or environment variables are required. The RDAP endpoint is a public ARIN service. WHOIS queries use the system's network access directly.

The RDAP request has a **10-second timeout** hardcoded in the `_ip_rdap` method.

## Dependencies

- `requests` -- HTTP client for RDAP queries.
- `python-whois` -- WHOIS protocol client for domain lookups.

## Usage Example

```python
from src.enrichers.whois_enricher import WhoIsEnricher

enricher = WhoIsEnricher()

# IP lookup via RDAP
result = enricher.enrich("8.8.8.8", "ip")
print(result)
# {"network_name": "GOOGLE", "country": "US", "org": "Google LLC"}

# Domain lookup via WHOIS
result = enricher.enrich("example.com", "domain")
print(result)
# {"registrar": "...", "creation_date": "...", "country": "...", "org": "..."}
```
