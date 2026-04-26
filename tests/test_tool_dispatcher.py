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
        assert "45.33.32.156" in values

    def test_dispatch_extract_iocs_uses_bound_alert(self, sample_alert_malicious):
        """When the model omits alert_json, the dispatcher falls back to the
        alert it was constructed with — this is the production path."""
        dispatcher = ToolDispatcher(current_alert=sample_alert_malicious)
        result = json.loads(dispatcher.dispatch("extract_iocs", {}))
        assert isinstance(result, list)
        values = [ioc["value"] for ioc in result]
        assert "45.33.32.156" in values

    def test_dispatch_extract_iocs_no_alert_raises(self):
        """No bound alert and no alert_json arg → ToolExecutionError, not silent empty list."""
        dispatcher = ToolDispatcher()
        with pytest.raises(ToolExecutionError):
            dispatcher.dispatch("extract_iocs", {})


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
        mock_resp.headers = {}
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
    @patch("enrichers.virustotal.requests.get")
    def test_dispatch_virustotal_rate_limited_returns_deferred(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        mock_resp.headers = {}
        mock_get.return_value = mock_resp

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "203.0.113.42",
            "ioc_type": "ip",
        }))
        assert result["deferred"] is True
        assert "retry_after" in result
        assert result["ioc_value"] == "203.0.113.42"
        assert result["ioc_type"] == "ip"
        assert mock_get.call_count == 1

    @patch.dict("os.environ", {"VT_API_KEY": "fake-key"})
    @patch("enrichers.virustotal.requests.get")
    @patch("enrichers.virustotal.time.time")
    def test_dispatch_virustotal_pre_request_deferral(self, mock_time, mock_get):
        mock_time.return_value = 1000.0

        dispatcher = ToolDispatcher()
        dispatcher._vt._remaining = 0
        dispatcher._vt._reset_time = 1060.0

        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "evil.com",
            "ioc_type": "domain",
        }))
        assert result["deferred"] is True
        assert result["retry_after"] == 1060.0
        mock_get.assert_not_called()

    @patch.dict("os.environ", {"VT_API_KEY": "fake-key"})
    @patch("enrichers.virustotal.requests.get")
    def test_dispatch_virustotal_reads_rate_limit_headers(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {
            "x-ratelimit-remaining": "2",
            "x-ratelimit-reset": "1700000000",
        }
        mock_resp.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {
                "malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 3,
            }}}
        }
        mock_resp.raise_for_status = MagicMock()
        mock_get.return_value = mock_resp

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "1.2.3.4",
            "ioc_type": "ip",
        }))
        assert result["found"] is True
        assert dispatcher._vt._remaining == 2
        assert dispatcher._vt._reset_time == 1700000000.0

    @patch.dict("os.environ", {"VT_API_KEY": "fake-key"})
    @patch("enrichers.virustotal.requests.get")
    def test_dispatch_virustotal_429_with_headers(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        mock_resp.headers = {
            "x-ratelimit-remaining": "0",
            "x-ratelimit-reset": "1700000060",
        }
        mock_get.return_value = mock_resp

        dispatcher = ToolDispatcher()
        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "evil.com",
            "ioc_type": "domain",
        }))
        assert result["deferred"] is True
        assert result["retry_after"] == 1700000060.0
        assert dispatcher._vt._remaining == 0

    @patch.dict("os.environ", {"VT_API_KEY": "fake-key"})
    @patch("enrichers.virustotal.requests.get")
    @patch("enrichers.virustotal.time.time")
    def test_dispatch_virustotal_retry_after_reset(self, mock_time, mock_get):
        mock_time.return_value = 1700000100.0

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {"x-ratelimit-remaining": "4", "x-ratelimit-reset": "1700000160"}
        mock_resp.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {
                "malicious": 5, "suspicious": 0, "harmless": 60, "undetected": 3,
            }}}
        }
        mock_resp.raise_for_status = MagicMock()
        mock_get.return_value = mock_resp

        dispatcher = ToolDispatcher()
        dispatcher._vt._remaining = 0
        dispatcher._vt._reset_time = 1700000060.0

        result = json.loads(dispatcher.dispatch("virustotal_lookup", {
            "ioc_value": "1.2.3.4",
            "ioc_type": "ip",
        }))
        assert result["found"] is True
        assert result["malicious"] == 5
        mock_get.assert_called_once()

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
            "issuetype": "Security Incident",
            "recommended_actions": "Block the IP",
            "labels": ["wazuh-alert"],
        }))
        # No Jira credentials → skipped
        assert result["status"] == "skipped"
        assert result["ticket_payload"]["summary"] == "Test incident"
        assert result["ticket_payload"]["issuetype"] == "Security Incident"

    def test_dispatch_jira_invalid_issuetype_raises(self):
        dispatcher = ToolDispatcher()
        with pytest.raises(ToolExecutionError):
            dispatcher.dispatch("create_jira_ticket", {
                "summary": "Test incident",
                "description": "Bad things happened",
                "priority": "High",
                "issuetype": "Email request",
                "recommended_actions": "Block the IP",
                "labels": ["wazuh-alert"],
            })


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
