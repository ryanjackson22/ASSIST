# WHOIS / RDAP Enricher

## Overview

The WHOIS/RDAP enricher (`src/enrichers/whois_enricher.py`) resolves ownership and registration information for IP addresses and domains. It uses two distinct lookup strategies depending on the IOC type:

- **IP addresses** are queried via the ARIN RDAP REST API.
- **Domains** are queried via traditional WHOIS using the `python-whois` library.

Any other IOC type is skipped with a reason message.

## How It Works

`WhoIsEnricher` extends the `Enricher` abstract base class defined in `src/enrichers/base.py`. The base class requires every enricher to implement an `enrich(ioc_value, ioc_type) -> dict` method.

When `enrich()` is called:

1. If `ioc_type` is `"ip"`, the enricher sends an HTTP GET to `{config.rdap_base_url}/{ip}` (default `https://rdap.arin.net/registry/ip`) with an `application/rdap+json` Accept header. The request is made through `request_with_retry` (`src/retry.py`) with a timeout of `config.whois_timeout`. The response is parsed to extract network name, country, and organization (pulled from the first vCard entity's `fn` field).
2. If `ioc_type` is `"domain"`, the enricher calls `whois.whois(domain)` via `retry_call` (also from `src/retry.py`) and extracts the registrar, creation date, country, and organization.
3. For any other `ioc_type`, it returns `{"skipped": True, "reason": "not applicable for type: <type>"}`.

Errors are caught and returned as structured dicts. Transient failures (`ConnectionError` / `Timeout` on the RDAP path, any `Exception` on the domain-WHOIS path) include `"retryable": true`, which signals to the agent that the failure is transient and worth one more attempt after other enrichment completes. Non-200 RDAP responses return `{"error": "RDAP returned HTTP <code>"}` without the retryable flag.

## Key Classes and Functions

### `WhoIsEnricher`

| Attribute / Method | Description |
|---|---|
| `name` | `"whois"` -- identifier used by the enrichment pipeline. |
| `enrich(ioc_value, ioc_type)` | Entry point. Routes to the appropriate lookup method based on IOC type. |
| `_ip_rdap(ip)` | Performs an RDAP lookup for an IP address against `config.rdap_base_url`. Returns network name, country, and org. |
| `_rdap_org(entities)` | Helper that walks RDAP entity vCard arrays to extract the organization's full name (`fn` property). |
| `_domain_whois(domain)` | Performs a WHOIS lookup for a domain via `whois.whois`. Returns registrar, creation date, country, and org. |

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

**RDAP non-200 response (not retryable):**
```json
{
  "error": "RDAP returned HTTP 404"
}
```

**Transient RDAP failure (retryable):**
```json
{
  "error": "rdap_unreachable: ConnectionError",
  "retryable": true
}
```

**Transient domain-WHOIS failure (retryable):**
```json
{
  "error": "<raised exception message>",
  "retryable": true
}
```

## Configuration

No API keys are required. The RDAP endpoint is a public ARIN service and WHOIS queries use the system's network access directly, but two env vars tune transport behavior:

| Variable | Required | Default | Description |
|---|---|---|---|
| `RDAP_BASE_URL` | No | `https://rdap.arin.net/registry/ip` | Base URL for the RDAP IP lookup. Useful for testing or alternate registries. |
| `WHOIS_TIMEOUT` | No | `10` | Per-request timeout (seconds) for the RDAP HTTP call. |

Retry behavior (max attempts, backoff base/max) is shared with every other HTTP-bearing enricher and is controlled by `RETRY_MAX_ATTEMPTS`, `RETRY_BASE_DELAY`, and `RETRY_MAX_DELAY` (see `src/config.py`).

## Dependencies

- `requests` -- HTTP client for RDAP queries.
- `python-whois` -- WHOIS protocol client for domain lookups.
- Internal: `config` (env var resolution), `retry.request_with_retry` / `retry.retry_call` (transient-failure retry wrappers), `.base.Enricher`.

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
