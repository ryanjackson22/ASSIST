import re
import ipaddress
from typing import List, Tuple

_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_SHA256_RE = re.compile(r'\b[a-fA-F0-9]{64}\b')
_MD5_RE = re.compile(r'\b[a-fA-F0-9]{32}\b')
_DOMAIN_RE = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
)

_PRIVATE_NETS = [
    ipaddress.ip_network(cidr) for cidr in (
        '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
        '127.0.0.0/8', '169.254.0.0/16', '0.0.0.0/8',
    )
]

# Wazuh alert fields known to carry structured IOC values
_IP_FIELDS = ('srcip', 'dstip', 'src_ip', 'dst_ip')
_DOMAIN_FIELDS = ('hostname', 'url', 'dsthost', 'srchost')
_HASH_FIELDS = (
    ('sha256', _SHA256_RE), ('sha256_after', _SHA256_RE),
    ('md5', _MD5_RE),       ('md5_after', _MD5_RE),
)


def _is_routable(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return not any(addr in net for net in _PRIVATE_NETS)
    except ValueError:
        return False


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
        # Scan full_log for routable IPs and SHA256 hashes only.
        # MD5 is omitted here to avoid false positives in unstructured text.
        for match in _SHA256_RE.finditer(text):
            yield match.group().lower(), 'sha256'

        for match in _IP_RE.finditer(text):
            ip = match.group()
            if _is_routable(ip):
                yield ip, 'ip'


def extract_iocs_from_alert(alert_json: dict) -> list[dict]:
    """Thin wrapper for tool dispatcher — accepts a single alert, returns dicts."""
    extractor = IOCExtractor()
    iocs = extractor.extract([alert_json])
    return [{"value": v, "type": t} for v, t in iocs]
