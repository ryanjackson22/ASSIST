from unittest.mock import MagicMock, patch

import pytest
import requests

from retry import request_with_retry, retry_call


@pytest.fixture
def fast_retries(monkeypatch):
    """Three attempts with negligible delays, for retry-behavior tests."""
    monkeypatch.setenv("RETRY_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("RETRY_BASE_DELAY", "0")


def _ok_response(status=200):
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status
    return resp


class TestRequestWithRetry:
    def test_returns_immediately_on_2xx(self, fast_retries):
        call = MagicMock(return_value=_ok_response(200))
        resp = request_with_retry(call, "https://example.test")
        assert resp.status_code == 200
        assert call.call_count == 1

    def test_retries_then_succeeds_on_connection_error(self, fast_retries):
        call = MagicMock(side_effect=[
            requests.ConnectionError("blip"),
            requests.ConnectionError("blip"),
            _ok_response(200),
        ])
        resp = request_with_retry(call, "https://example.test")
        assert resp.status_code == 200
        assert call.call_count == 3

    def test_retries_then_succeeds_on_timeout(self, fast_retries):
        call = MagicMock(side_effect=[requests.Timeout(), _ok_response(200)])
        resp = request_with_retry(call, "https://example.test")
        assert resp.status_code == 200
        assert call.call_count == 2

    def test_retries_on_5xx(self, fast_retries):
        call = MagicMock(side_effect=[_ok_response(503), _ok_response(502), _ok_response(200)])
        resp = request_with_retry(call, "https://example.test")
        assert resp.status_code == 200
        assert call.call_count == 3

    def test_does_not_retry_on_4xx(self, fast_retries):
        call = MagicMock(return_value=_ok_response(404))
        resp = request_with_retry(call, "https://example.test")
        assert resp.status_code == 404
        assert call.call_count == 1

    def test_exhausted_retries_raise(self, fast_retries):
        call = MagicMock(side_effect=requests.ConnectionError("dead"))
        with pytest.raises(requests.ConnectionError):
            request_with_retry(call, "https://example.test")
        assert call.call_count == 3

    def test_exhausted_5xx_returns_last_response(self, fast_retries):
        call = MagicMock(return_value=_ok_response(503))
        resp = request_with_retry(call, "https://example.test")
        assert resp.status_code == 503
        assert call.call_count == 3


class TestRetryCall:
    def test_returns_immediately_on_success(self, fast_retries):
        func = MagicMock(return_value="ok")
        assert retry_call(func) == "ok"
        assert func.call_count == 1

    def test_retries_then_succeeds(self, fast_retries):
        func = MagicMock(side_effect=[RuntimeError("boom"), "ok"])
        assert retry_call(func) == "ok"
        assert func.call_count == 2

    def test_only_retries_specified_exception(self, fast_retries):
        func = MagicMock(side_effect=ValueError("nope"))
        with pytest.raises(ValueError):
            retry_call(func, retry_on=(RuntimeError,))
        assert func.call_count == 1

    def test_exhausted_retries_raise(self, fast_retries):
        func = MagicMock(side_effect=RuntimeError("dead"))
        with pytest.raises(RuntimeError):
            retry_call(func)
        assert func.call_count == 3


class TestEnricherRetryIntegration:
    """Sanity check: enrichers actually use the retry helper end-to-end."""

    def test_vt_retries_on_connection_error(self, fast_retries):
        from enrichers.virustotal import VirusTotalEnricher

        with patch.dict("os.environ", {"VT_API_KEY": "k"}):
            enricher = VirusTotalEnricher()

        with patch("enrichers.virustotal.requests.get",
                   side_effect=requests.ConnectionError) as mock_get:
            result = enricher.enrich("8.8.8.8", "ip")

        assert result["error"] == "connection_failed"
        assert result["retryable"] is True
        assert mock_get.call_count == 3

    def test_jira_retries_on_5xx(self, fast_retries):
        from jira_builder import JiraTicketBuilder

        with patch.dict("os.environ", {
            "JIRA_URL": "https://test.atlassian.net",
            "JIRA_PROJECT": "SOC",
            "JIRA_EMAIL": "x@y.z",
            "JIRA_API_TOKEN": "t",
        }):
            builder = JiraTicketBuilder()

        ok = MagicMock()
        ok.json.return_value = {"key": "SOC-1"}
        ok.raise_for_status = MagicMock()
        ok.status_code = 200

        bad = MagicMock(spec=requests.Response)
        bad.status_code = 503

        with patch("jira_builder.requests.post", side_effect=[bad, bad, ok]) as mock_post:
            result = builder.create_ticket(
                summary="s", description="d", priority="High",
                issuetype="Security Incident",
                recommended_actions="a", labels=["wazuh-alert"],
            )

        assert result["status"] == "created"
        assert mock_post.call_count == 3
