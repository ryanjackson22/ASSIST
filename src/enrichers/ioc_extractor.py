import re
import ipaddress
from typing import List, Tuple

_SHA256_RE = re.compile(r'\b[a-fA-F0-9]{64}\b')
_MD5_RE = re.compile(r'\b[a-fA-F0-9]{32}\b')
_DOMAIN_RE = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
)

# Wazuh alert fields known to carry structured IOC values
_IP_FIELDS = ('srcip', 'dstip', 'src_ip', 'dst_ip')
_DOMAIN_FIELDS = ('hostname', 'url', 'dsthost', 'srchost')
_HASH_FIELDS = (
    ('sha256', _SHA256_RE), ('sha256_after', _SHA256_RE),
    ('md5', _MD5_RE),       ('md5_after', _MD5_RE),
)


def _is_routable(ip_str: str) -> bool:
    # is_global covers private, loopback, link-local, reserved, benchmark,
    # documentation (TEST-NET), CGNAT, broadcast, and IPv6 non-global ranges.
    # Multicast is not captured by is_global in CPython, so we exclude it explicitly.
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


class IOCExtractor:
    def extract(self, alerts: List[dict]) -> List[Tuple[str, str]]:
        """Return a deduplicated list of (ioc_value, ioc_type) tuples."""
        seen: set = set()
        iocs: List[Tuple[str, str]] = []

        for alert in alerts:
            for value, ioc_type in self._from_alert(alert):
                if value not in seen:
                    seen.add(value)
                    iocs.append((value, ioc_type))

        return iocs

    def _from_alert(self, alert: dict):
        yield from self._from_fields(alert.get('data', {}))
        yield from self._from_fields(alert.get('syscheck', {}))
        yield from self._from_text(alert.get('full_log', ''))

    def _from_fields(self, fields: dict):
        for key in _IP_FIELDS:
            val = fields.get(key, '')
            if val and _is_routable(val):
                yield val, 'ip'

        for key in _DOMAIN_FIELDS:
            val = fields.get(key, '')
            if val and _DOMAIN_RE.fullmatch(val):
                yield val.lower(), 'domain'

        for key, pattern in _HASH_FIELDS:
            val = fields.get(key, '')
            if val and pattern.fullmatch(val):
                ioc_type = 'sha256' if len(val) == 64 else 'md5'
                yield val.lower(), ioc_type

    def _from_text(self, text: str):
        # Free-text IP scanning was removed: it sent version strings, build
        # numbers, and other dotted-quad noise to VirusTotal. IPs come from
        # structured Wazuh fields only. SHA-256 stays — 64-hex collisions
        # in log text are rare.
        for match in _SHA256_RE.finditer(text):
            yield match.group().lower(), 'sha256'


def extract_iocs_from_alert(alert_json: dict) -> list[dict]:
    """Thin wrapper for tool dispatcher — accepts a single alert, returns dicts."""
    extractor = IOCExtractor()
    iocs = extractor.extract([alert_json])
    return [{"value": v, "type": t} for v, t in iocs]
