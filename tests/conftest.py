import sys
import os
import pytest

# Add src/ to path so imports work without installing as a package
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture(autouse=True)
def _disable_retries(monkeypatch):
    """Default tests to a single attempt so retry backoff doesn't slow the suite.
    Tests that exercise retry behavior set RETRY_MAX_ATTEMPTS explicitly."""
    monkeypatch.setenv("RETRY_MAX_ATTEMPTS", "1")
    monkeypatch.setenv("RETRY_BASE_DELAY", "0")


@pytest.fixture
def sample_alert_malicious():
    """Wazuh alert with a known-bad public IP and SHA256 hash."""
    return {
        "timestamp": "2026-03-26T17:01:00+00:00",
        "rule": {
            "level": 12,
            "description": "Outbound connection to known malicious IP",
            "id": "100200",
        },
        "agent": {"id": "001", "name": "web-server-01", "ip": "10.0.1.5"},
        "data": {
            "srcip": "203.0.113.42",
            "dstip": "198.51.100.7",
        },
        "full_log": (
            "Mar 26 17:01:00 web-server-01 sshd[12345]: "
            "Connection from 203.0.113.42 port 22 sha256: "
            "a]b]c]d]e]f "  # not a hash
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ),
    }


@pytest.fixture
def sample_alert_benign():
    """Low-level syscheck alert with only private IPs."""
    return {
        "timestamp": "2026-03-26T17:02:00+00:00",
        "rule": {
            "level": 3,
            "description": "File integrity checksum changed",
            "id": "550",
        },
        "agent": {"id": "002", "name": "app-server-02", "ip": "192.168.1.10"},
        "data": {
            "srcip": "192.168.1.10",
        },
        "syscheck": {
            "path": "/etc/hosts",
            "md5_after": "d41d8cd98f00b204e9800998ecf8427e",
        },
        "full_log": "Integrity checksum changed for: '/etc/hosts'",
    }


@pytest.fixture
def sample_alert_no_iocs():
    """Alert with no extractable IOCs."""
    return {
        "timestamp": "2026-03-26T17:03:00+00:00",
        "rule": {
            "level": 5,
            "description": "Authentication failure",
            "id": "5503",
        },
        "agent": {"id": "003", "name": "auth-server", "ip": "10.0.0.1"},
        "data": {},
        "full_log": "Failed password for admin from local console",
    }


@pytest.fixture
def mock_vt_response_malicious():
    """Canned VirusTotal response for a malicious IOC."""
    return {
        "found": True,
        "malicious": 15,
        "suspicious": 2,
        "harmless": 50,
        "undetected": 5,
    }


@pytest.fixture
def mock_vt_response_clean():
    """Canned VirusTotal response for a clean IOC."""
    return {
        "found": True,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 70,
        "undetected": 2,
    }


@pytest.fixture
def mock_whois_response():
    """Canned WhoIs/RDAP response."""
    return {
        "network_name": "EXAMPLE-NET",
        "country": "US",
        "org": "Example Corp",
    }
