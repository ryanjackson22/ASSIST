# VirusTotal Enricher

## Overview

The VirusTotal enricher (`src/enrichers/virustotal.py`) queries the VirusTotal v3 API to retrieve threat-analysis statistics for IPs, domains, and file hashes. It reports how many antivirus engines flagged an indicator as malicious, suspicious, harmless, or undetected.

## How It Works

`VirusTotalEnricher` extends the `Enricher` base class. On instantiation it reads the `VT_API_KEY` environment variable and raises `EnricherConfigError` if it is missing.

When `enrich()` is called:

1. The IOC type is mapped to a VirusTotal API endpoint via `_endpoint()`. Supported types: `ip`, `domain`, `md5`, `sha256`. Unsupported types are skipped.
2. A GET request is sent with the API key in the `x-apikey` header and a 10-second timeout.
3. Rate limiting (HTTP 429) is handled with automatic retries using a backoff schedule of 15s, 30s, and 60s, for up to 3 retries.
4. A 404 response returns `{"found": False}`.
5. On success, `last_analysis_stats` is extracted from the response and returned.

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

### Module-Level Constants

| Constant | Value | Description |
|---|---|---|
| `_MAX_RETRIES` | `3` | Maximum number of retry attempts on rate limiting. |
| `_BACKOFF_SCHEDULE` | `[15, 30, 60]` | Delay in seconds between retries. |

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

**Rate limited (after exhausting retries):**
```json
{
  "error": "rate_limited",
  "message": "VirusTotal rate limit exceeded after retries"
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
