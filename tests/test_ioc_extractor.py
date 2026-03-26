from enrichers.ioc_extractor import IOCExtractor, extract_iocs_from_alert


class TestIOCExtractor:
    def setup_method(self):
        self.extractor = IOCExtractor()

    def test_extract_ip_from_data_fields(self, sample_alert_malicious):
        iocs = self.extractor.extract([sample_alert_malicious])
        ip_iocs = [(v, t) for v, t in iocs if t == "ip"]
        values = [v for v, _ in ip_iocs]
        assert "203.0.113.42" in values
        assert "198.51.100.7" in values

    def test_filter_private_ips(self):
        alert = {"data": {"srcip": "192.168.1.1"}, "full_log": ""}
        iocs = self.extractor.extract([alert])
        ip_values = [v for v, t in iocs if t == "ip"]
        assert "192.168.1.1" not in ip_values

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
        """Same IP in srcip and full_log should only appear once."""
        alert = {
            "data": {"srcip": "203.0.113.42"},
            "full_log": "Connection from 203.0.113.42",
        }
        iocs = self.extractor.extract([alert])
        ip_values = [v for v, t in iocs if t == "ip"]
        assert ip_values.count("203.0.113.42") == 1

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
