import json
import pytest
import requests
from unittest.mock import patch, MagicMock
from agent import ToolDispatcher
from exceptions import ToolExecutionError, UnknownToolError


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

    @patch.dict("os.environ", {"VT_API_KEY": "fake-key"})
    @patch("enrichers.virustotal.time.sleep")
    @patch("enrichers.virustotal.requests.get")
    def test_dispatch_virustotal_rate_limited(self, mock_get, mock_sleep):
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        mock_get.return_value = mock_resp

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "203.0.113.42",
            "ioc_type": "ip",
        }))
        assert result["error"] == "rate_limited"
        assert mock_get.call_count == 4  # 1 initial + 3 retries
        assert mock_sleep.call_count == 3
        mock_sleep.assert_any_call(15)
        mock_sleep.assert_any_call(30)
        mock_sleep.assert_any_call(60)

    @patch.dict("os.environ", {"VT_API_KEY": "fake-key"})
    @patch("enrichers.virustotal.requests.get")
    def test_dispatch_virustotal_connection_error(self, mock_get):
        mock_get.side_effect = requests.ConnectionError("network down")

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "203.0.113.42",
            "ioc_type": "ip",
        }))
        assert result["error"] == "connection_failed"

    @patch.dict("os.environ", {"VT_API_KEY": "fake-key"})
    @patch("enrichers.virustotal.requests.get")
    def test_dispatch_virustotal_timeout(self, mock_get):
        mock_get.side_effect = requests.Timeout("timed out")

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "203.0.113.42",
            "ioc_type": "ip",
        }))
        assert result["error"] == "timeout"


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
        with pytest.raises(UnknownToolError, match="nonexistent_tool") as exc_info:
            dispatcher.dispatch("nonexistent_tool", {})
        assert exc_info.value.tool_name == "nonexistent_tool"

    def test_dispatch_exception_handling(self):
        dispatcher = ToolDispatcher()
        # A tool raising an exception should produce a ToolExecutionError
        with patch.object(dispatcher._whois, "enrich", side_effect=RuntimeError("boom")):
            with pytest.raises(ToolExecutionError, match="boom") as exc_info:
                dispatcher.dispatch("whois_lookup", {
                    "ioc_value": "1.2.3.4",
                    "ioc_type": "ip",
                })
        assert exc_info.value.tool_name == "whois_lookup"
        assert isinstance(exc_info.value.cause, RuntimeError)
