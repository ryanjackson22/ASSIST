# IOC Extractor

## Overview

The IOC extractor (`src/enrichers/ioc_extractor.py`) scans Wazuh alert payloads to identify Indicators of Compromise (IOCs). It extracts IP addresses, domains, MD5 hashes, and SHA-256 hashes from both structured alert fields and unstructured log text, returning a deduplicated list of findings.

## How It Works

Extraction happens in two phases for each alert:

1. **Structured field extraction** (`_from_fields`) -- Looks for IOCs in known Wazuh alert fields within the `data` and `syscheck` sub-objects:
   - IP fields: `srcip`, `dstip`, `src_ip`, `dst_ip`
   - Domain fields: `hostname`, `url`, `dsthost`, `srchost`
   - Hash fields: `sha256`, `sha256_after`, `md5`, `md5_after`

2. **Unstructured text extraction** (`_from_text`) -- Applies a regex pattern to the `full_log` field. Only SHA-256 hashes are extracted from free text. IP and MD5 extraction from log text is intentionally skipped: dotted-quad strings (version numbers, build IDs) and 32-character hex strings frequently appear in logs as non-IOC noise, and forwarding them to VirusTotal leaks log content to a third party.

All extracted IPs are filtered through a routability check based on `ipaddress.ip_address(...).is_global`, which excludes private (RFC 1918), loopback, link-local, multicast, reserved, benchmark, documentation (TEST-NET), CGNAT (RFC 6598), and all IPv6 non-global ranges. Results are deduplicated across all alerts.

## Key Classes and Functions

### `IOCExtractor`

| Method | Description |
|---|---|
| `extract(alerts)` | Accepts a list of alert dicts. Returns a deduplicated `List[Tuple[str, str]]` of `(ioc_value, ioc_type)` pairs. |
| `_from_alert(alert)` | Generator that yields IOCs from a single alert by delegating to field and text extractors. |
| `_from_fields(fields)` | Generator that checks known structured fields for IPs, domains, and hashes. |
| `_from_text(text)` | Generator that applies regex to unstructured `full_log` text for SHA-256 hashes only. |

### `extract_iocs_from_alert(alert_json)`

A convenience wrapper designed for the tool dispatcher. Accepts a single alert dict and returns a list of `{"value": ..., "type": ...}` dicts instead of tuples.

### Module-Level Constants

| Constant | Description |
|---|---|
| `_SHA256_RE` | Regex matching 64-character hex strings. |
| `_MD5_RE` | Regex matching 32-character hex strings. |
| `_DOMAIN_RE` | Regex matching valid domain names with TLDs. |
| `_IP_FIELDS` | Tuple of alert field names that may contain IPs. |
| `_DOMAIN_FIELDS` | Tuple of alert field names that may contain domains. |
| `_HASH_FIELDS` | List of `(field_name, regex)` pairs for hash fields. |

### `_is_routable(ip_str)`

Utility function that returns `True` only if the IP is globally routable per `ipaddress.ip_address(...).is_global`. Returns `False` for any private, loopback, link-local, multicast, reserved, benchmark, documentation, or CGNAT address (IPv4 and IPv6), and for invalid IP strings.

## Inputs and Outputs

### Inputs

`IOCExtractor.extract()` expects a list of Wazuh alert dicts. Each alert may contain:

```json
{
  "data": {
    "srcip": "45.33.32.156",
    "hostname": "malware.example.com"
  },
  "syscheck": {
    "sha256_after": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  },
  "full_log": "Connection accepted; payload sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

### Outputs

**`IOCExtractor.extract()` returns:**
```python
[
    ("45.33.32.156", "ip"),
    ("malware.example.com", "domain"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256"),
]
```

**`extract_iocs_from_alert()` returns:**
```json
[
  {"value": "45.33.32.156", "type": "ip"},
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
    {"data": {"srcip": "45.33.32.156"}, "full_log": ""},
    {"data": {"dstip": "8.8.4.4"}, "full_log": ""},
]
iocs = extractor.extract(alerts)
# [("45.33.32.156", "ip"), ("8.8.4.4", "ip")]

# Single-alert extraction for the tool dispatcher
result = extract_iocs_from_alert({"data": {"srcip": "45.33.32.156"}, "full_log": ""})
# [{"value": "45.33.32.156", "type": "ip"}]
```
