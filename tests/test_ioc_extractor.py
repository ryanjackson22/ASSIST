import pytest

from enrichers.ioc_extractor import IOCExtractor, extract_iocs_from_alert


class TestIOCExtractor:
    def setup_method(self):
        self.extractor = IOCExtractor()

    def test_extract_ip_from_data_fields(self, sample_alert_malicious):
        iocs = self.extractor.extract([sample_alert_malicious])
        ip_iocs = [(v, t) for v, t in iocs if t == "ip"]
        values = [v for v, _ in ip_iocs]
        assert "45.33.32.156" in values
        assert "8.8.4.4" in values

    def test_filter_private_ips(self):
        alert = {"data": {"srcip": "192.168.1.1"}, "full_log": ""}
        iocs = self.extractor.extract([alert])
        ip_values = [v for v, t in iocs if t == "ip"]
        assert "192.168.1.1" not in ip_values

    @pytest.mark.parametrize("ip", [
        "100.64.0.1",      # CGNAT (RFC 6598)
        "203.0.113.1",     # TEST-NET-3 (RFC 5737)
        "198.51.100.1",    # TEST-NET-2 (RFC 5737)
        "192.0.2.1",       # TEST-NET-1 (RFC 5737)
        "224.0.0.1",       # multicast
        "240.0.0.1",       # reserved (class E)
        "198.18.0.1",      # benchmark (RFC 2544)
        "fd00::1",         # IPv6 ULA
        "::1",             # IPv6 loopback
        "fe80::1",         # IPv6 link-local
    ])
    def test_filter_reserved_ranges(self, ip):
        alert = {"data": {"srcip": ip}, "full_log": ""}
        iocs = self.extractor.extract([alert])
        ip_values = [v for v, t in iocs if t == "ip"]
        assert ip not in ip_values, f"{ip} should be filtered as non-routable"

    def test_no_ip_extraction_from_full_log_text(self):
        """IPs in free-text log content are not extracted — only structured fields."""
        alert = {
            "data": {},
            "full_log": "nginx/1.14.2 received request from version 1.2.3.4",
        }
        iocs = self.extractor.extract([alert])
        ip_values = [v for v, t in iocs if t == "ip"]
        assert ip_values == []

    def test_extract_sha256_from_full_log(self, sample_alert_malicious):
        iocs = self.extractor.extract([sample_alert_malicious])
        sha_iocs = [(v, t) for v, t in iocs if t == "sha256"]
        assert len(sha_iocs) >= 1
        assert sha_iocs[0][0] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_extract_domain_from_fields(self):
        alert = {"data": {"hostname": "evil.example.com"}, "full_log": ""}
        iocs = self.extractor.extract([alert])
        domain_iocs = [(v, t) for v, t in iocs if t == "domain"]
        assert ("evil.example.com", "domain") in domain_iocs

    def test_deduplication(self):
        """Same IP appearing in srcip and dstip should only appear once."""
        alert = {
            "data": {"srcip": "45.33.32.156", "dstip": "45.33.32.156"},
            "full_log": "",
        }
        iocs = self.extractor.extract([alert])
        ip_values = [v for v, t in iocs if t == "ip"]
        assert ip_values.count("45.33.32.156") == 1

    def test_no_iocs(self, sample_alert_no_iocs):
        iocs = self.extractor.extract([sample_alert_no_iocs])
        assert iocs == []

    def test_extract_md5_from_syscheck(self, sample_alert_benign):
        iocs = self.extractor.extract([sample_alert_benign])
        md5_iocs = [(v, t) for v, t in iocs if t == "md5"]
        assert len(md5_iocs) == 1
        assert md5_iocs[0][0] == "d41d8cd98f00b204e9800998ecf8427e"


class TestExtractIocsFromAlertWrapper:
    def test_returns_dict_format(self, sample_alert_malicious):
        result = extract_iocs_from_alert(sample_alert_malicious)
        assert isinstance(result, list)
        assert all(isinstance(item, dict) for item in result)
        assert all("value" in item and "type" in item for item in result)

    def test_empty_alert(self, sample_alert_no_iocs):
        result = extract_iocs_from_alert(sample_alert_no_iocs)
        assert result == []
