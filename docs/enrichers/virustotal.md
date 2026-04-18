# VirusTotal Enricher

## Overview

The VirusTotal enricher (`src/enrichers/virustotal.py`) queries the VirusTotal v3 API to retrieve threat-analysis statistics for IPs, domains, and file hashes. It reports how many antivirus engines flagged an indicator as malicious, suspicious, harmless, or undetected.

## How It Works

`VirusTotalEnricher` extends the `Enricher` base class. On instantiation it reads the `VT_API_KEY` environment variable and raises `EnricherConfigError` if it is missing.

When `enrich()` is called:

1. The IOC type is mapped to a VirusTotal API endpoint via `_endpoint()`. Supported types: `ip`, `domain`, `md5`, `sha256`. Unsupported types are skipped.
2. Before making a request, the enricher checks if the API rate limit is known to be exhausted (via stored state from previous responses). If so, it returns a **deferred response** immediately without making an API call.
3. A GET request is sent with the API key in the `x-apikey` header and a 10-second timeout.
4. After every response, rate-limit headers (`x-ratelimit-remaining`, `x-ratelimit-reset`) are read and stored to track quota state.
5. If the API returns HTTP 429, the enricher returns a deferred response containing the reset timestamp, IOC value, and IOC type — allowing the caller to retry later.
6. A 404 response returns `{"found": False}`.
7. On success, `last_analysis_stats` is extracted from the response and returned.

The deferral model avoids blocking the pipeline. The agentic triage loop continues with other enrichment (WhoIs, IOC extraction) while VT quota recovers, then retries deferred lookups before making a final triage decision.

Connection errors and timeouts are caught and returned as structured error dicts rather than raising exceptions.

## Key Classes and Functions

### `VirusTotalEnricher`

| Attribute / Method | Description |
|---|---|
| `name` | `"virustotal"` -- identifier used by the enrichment pipeline. |
| `_BASE` | Base URL: `https://www.virustotal.com/api/v3`. |
| `__init__()` | Reads `VT_API_KEY` from the environment. Raises `EnricherConfigError` if not set. |
| `enrich(ioc_value, ioc_type)` | Main entry point. Queries VirusTotal and returns analysis stats. |
| `_endpoint(value, ioc_type)` | Maps an IOC type to the correct API URL. Returns `None` for unsupported types. |

### Instance Attributes (Rate-Limit State)

| Attribute | Type | Description |
|---|---|---|
| `_remaining` | `int \| None` | Remaining API requests in the current window, from `x-ratelimit-remaining` header. |
| `_reset_time` | `float` | Unix timestamp when the rate-limit window resets, from `x-ratelimit-reset` header. |

### Helper Methods

| Method | Description |
|---|---|
| `_is_rate_limited()` | Returns `True` if quota is known to be exhausted and the reset time has not passed. |
| `_build_deferred(ioc_value, ioc_type)` | Constructs a deferred response dict with `retry_after`, `ioc_value`, and `ioc_type`. |
| `_update_rate_limit_state(resp)` | Reads rate-limit headers from the response and updates `_remaining` and `_reset_time`. |

## Inputs and Outputs

### Inputs

| Parameter | Type | Description |
|---|---|---|
| `ioc_value` | `str` | The indicator value (e.g., `"8.8.8.8"`, `"example.com"`, a file hash). |
| `ioc_type` | `str` | One of `"ip"`, `"domain"`, `"md5"`, `"sha256"`. |

### Outputs

**Found:**
```json
{
  "found": true,
  "malicious": 5,
  "suspicious": 1,
  "harmless": 62,
  "undetected": 10
}
```

**Not found (404):**
```json
{
  "found": false
}
```

**Unsupported type:**
```json
{
  "skipped": true,
  "reason": "unsupported type: url"
}
```

**Deferred (rate limit reached):**
```json
{
  "deferred": true,
  "retry_after": 1700000060.0,
  "ioc_value": "8.8.8.8",
  "ioc_type": "ip"
}
```

**Connection / timeout error:**
```json
{
  "error": "timeout",
  "message": "VirusTotal API request timed out"
}
```

## Configuration

| Variable | Required | Description |
|---|---|---|
| `VT_API_KEY` | Yes | VirusTotal API key. Must be set as an environment variable. |

The enricher will fail fast at construction time if the key is missing.

## Dependencies

- `requests` -- HTTP client for API calls.

## Usage Example

```python
import os
os.environ["VT_API_KEY"] = "your-api-key-here"

from src.enrichers.virustotal import VirusTotalEnricher

enricher = VirusTotalEnricher()

# Check an IP
result = enricher.enrich("8.8.8.8", "ip")

# Check a file hash
result = enricher.enrich("d41d8cd98f00b204e9800998ecf8427e", "md5")
```
