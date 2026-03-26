import json
from unittest.mock import patch, MagicMock
from agent import ToolDispatcher


class TestToolDispatcherExtractIocs:
    def test_dispatch_extract_iocs(self, sample_alert_malicious):
        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("extract_iocs", {
            "alert_json": sample_alert_malicious,
        }))
        assert isinstance(result, list)
        values = [ioc["value"] for ioc in result]
        assert "203.0.113.42" in values


class TestToolDispatcherVirusTotal:
    def test_dispatch_virustotal_no_key(self):
        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "203.0.113.42",
            "ioc_type": "ip",
        }))
        assert "error" in result
        assert "not configured" in result["error"]

    @patch.dict("os.environ", {"VT_API_KEY": "fake-key"})
    @patch("enrichers.virustotal.requests.get")
    def test_dispatch_virustotal_with_key(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 15,
                        "suspicious": 2,
                        "harmless": 50,
                        "undetected": 5,
                    }
                }
            }
        }
        mock_resp.raise_for_status = MagicMock()
        mock_get.return_value = mock_resp

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "203.0.113.42",
            "ioc_type": "ip",
        }))
        assert result["found"] is True
        assert result["malicious"] == 15


class TestToolDispatcherWhois:
    @patch("enrichers.whois_enricher.requests.get")
    def test_dispatch_whois_ip(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "name": "EXAMPLE-NET",
            "country": "US",
            "entities": [
                {
                    "vcardArray": [
                        "vcard",
                        [["fn", {}, "text", "Example Corp"]],
                    ]
                }
            ],
        }
        mock_get.return_value = mock_resp

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("whois_lookup", {
            "ioc_value": "203.0.113.42",
            "ioc_type": "ip",
        }))
        assert result["org"] == "Example Corp"
        assert result["country"] == "US"

    @patch("enrichers.whois_enricher.whois.whois")
    def test_dispatch_whois_domain(self, mock_whois):
        mock_whois.return_value = MagicMock(
            registrar="Example Registrar",
            creation_date="2020-01-01",
            country="US",
            org="Example Corp",
        )

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("whois_lookup", {
            "ioc_value": "evil.example.com",
            "ioc_type": "domain",
        }))
        assert result["registrar"] == "Example Registrar"
        assert result["org"] == "Example Corp"


class TestToolDispatcherJira:
    def test_dispatch_jira(self):
        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("create_jira_ticket", {
            "summary": "Test incident",
            "description": "Bad things happened",
            "priority": "High",
            "recommended_actions": "Block the IP",
            "labels": ["wazuh-alert"],
        }))
        # No Jira credentials → skipped
        assert result["status"] == "skipped"
        assert result["ticket_payload"]["summary"] == "Test incident"


class TestToolDispatcherEdgeCases:
    def test_dispatch_unknown_tool(self):
        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("nonexistent_tool", {}))
        assert "error" in result
        assert "Unknown tool" in result["error"]

    def test_dispatch_exception_handling(self):
        dispatcher = ToolDispatcher()
        # Pass invalid input to whois_lookup to trigger an exception
        with patch.object(dispatcher._whois, "enrich", side_effect=RuntimeError("boom")):
            result = json.loads(dispatcher.dispatch("whois_lookup", {
                "ioc_value": "1.2.3.4",
                "ioc_type": "ip",
            }))
        assert "error" in result
        assert "boom" in result["error"]
