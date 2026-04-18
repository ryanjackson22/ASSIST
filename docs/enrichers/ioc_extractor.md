# IOC Extractor

## Overview

The IOC extractor (`src/enrichers/ioc_extractor.py`) scans Wazuh alert payloads to identify Indicators of Compromise (IOCs). It extracts IP addresses, domains, MD5 hashes, and SHA-256 hashes from both structured alert fields and unstructured log text, returning a deduplicated list of findings.

## How It Works

Extraction happens in two phases for each alert:

1. **Structured field extraction** (`_from_fields`) -- Looks for IOCs in known Wazuh alert fields within the `data` and `syscheck` sub-objects:
   - IP fields: `srcip`, `dstip`, `src_ip`, `dst_ip`
   - Domain fields: `hostname`, `url`, `dsthost`, `srchost`
   - Hash fields: `sha256`, `sha256_after`, `md5`, `md5_after`

2. **Unstructured text extraction** (`_from_text`) -- Applies regex patterns to the `full_log` field. Only SHA-256 hashes and IP addresses are extracted from free text; MD5 is intentionally skipped to avoid false positives from 32-character hex strings that are not actually hashes.

All extracted IPs are filtered through a routability check that excludes RFC 1918 private ranges, loopback, link-local, and `0.0.0.0/8` addresses. Results are deduplicated across all alerts.

## Key Classes and Functions

### `IOCExtractor`

| Method | Description |
|---|---|
| `extract(alerts)` | Accepts a list of alert dicts. Returns a deduplicated `List[Tuple[str, str]]` of `(ioc_value, ioc_type)` pairs. |
| `_from_alert(alert)` | Generator that yields IOCs from a single alert by delegating to field and text extractors. |
| `_from_fields(fields)` | Generator that checks known structured fields for IPs, domains, and hashes. |
| `_from_text(text)` | Generator that applies regex to unstructured `full_log` text for SHA-256 and IPs only. |

### `extract_iocs_from_alert(alert_json)`

A convenience wrapper designed for the tool dispatcher. Accepts a single alert dict and returns a list of `{"value": ..., "type": ...}` dicts instead of tuples.

### Module-Level Constants

| Constant | Description |
|---|---|
| `_IP_RE` | Regex matching IPv4 addresses. |
| `_SHA256_RE` | Regex matching 64-character hex strings. |
| `_MD5_RE` | Regex matching 32-character hex strings. |
| `_DOMAIN_RE` | Regex matching valid domain names with TLDs. |
| `_PRIVATE_NETS` | List of `ipaddress.ip_network` objects for non-routable address ranges. |
| `_IP_FIELDS` | Tuple of alert field names that may contain IPs. |
| `_DOMAIN_FIELDS` | Tuple of alert field names that may contain domains. |
| `_HASH_FIELDS` | List of `(field_name, regex)` pairs for hash fields. |

### `_is_routable(ip_str)`

Utility function that returns `True` if the given IP string is not within any of the private/reserved network ranges. Returns `False` for invalid IP strings.

## Inputs and Outputs

### Inputs

`IOCExtractor.extract()` expects a list of Wazuh alert dicts. Each alert may contain:

```json
{
  "data": {
    "srcip": "203.0.113.5",
    "hostname": "malware.example.com"
  },
  "syscheck": {
    "sha256_after": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  },
  "full_log": "Connection from 198.51.100.1 detected..."
}
```

### Outputs

**`IOCExtractor.extract()` returns:**
```python
[
    ("203.0.113.5", "ip"),
    ("malware.example.com", "domain"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256"),
    ("198.51.100.1", "ip"),
]
```

**`extract_iocs_from_alert()` returns:**
```json
[
  {"value": "203.0.113.5", "type": "ip"},
  {"value": "malware.example.com", "type": "domain"}
]
```

## Configuration

No configuration or environment variables are required. All patterns and field names are defined as module-level constants.

## Dependencies

- `re` -- Regular expressions (standard library).
- `ipaddress` -- IP address validation and network membership checks (standard library).

## Usage Example

```python
from src.enrichers.ioc_extractor import IOCExtractor, extract_iocs_from_alert

# Batch extraction from multiple alerts
extractor = IOCExtractor()
alerts = [
    {"data": {"srcip": "203.0.113.5"}, "full_log": ""},
    {"data": {"dstip": "198.51.100.1"}, "full_log": ""},
]
iocs = extractor.extract(alerts)
# [("203.0.113.5", "ip"), ("198.51.100.1", "ip")]

# Single-alert extraction for the tool dispatcher
result = extract_iocs_from_alert({"data": {"srcip": "203.0.113.5"}, "full_log": ""})
# [{"value": "203.0.113.5", "type": "ip"}]
```
