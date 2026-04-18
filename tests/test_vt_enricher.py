import time
from unittest.mock import patch, MagicMock

import pytest
from enrichers.virustotal import VirusTotalEnricher


@pytest.fixture
def vt_enricher():
    """Create a VirusTotalEnricher with a fake API key."""
    with patch.dict("os.environ", {"VT_API_KEY": "test-key-123"}):
        return VirusTotalEnricher()


def _make_response(status_code=200, json_body=None, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = json_body or {}
    resp.raise_for_status = MagicMock()
    return resp


class TestVirusTotalDeferral:
    """End-to-end tests for VT rate-limit deferral flow."""

    def test_successful_enrichment_returns_stats(self, vt_enricher):
        body = {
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
        resp = _make_response(200, body, {"x-ratelimit-remaining": "3", "x-ratelimit-reset": "9999999999"})

        with patch("enrichers.virustotal.requests.get", return_value=resp):
            result = vt_enricher.enrich("203.0.113.42", "ip")

        assert result == {"found": True, "malicious": 15, "suspicious": 2, "harmless": 50, "undetected": 5}

    def test_429_triggers_deferral(self, vt_enricher):
        reset_ts = str(time.time() + 120)
        resp = _make_response(429, headers={"x-ratelimit-reset": reset_ts})

        with patch("enrichers.virustotal.requests.get", return_value=resp):
            result = vt_enricher.enrich("198.51.100.7", "ip")

        assert result["deferred"] is True
        assert result["ioc_value"] == "198.51.100.7"
        assert result["ioc_type"] == "ip"
        assert result["retry_after"] == float(reset_ts)

    def test_429_without_reset_header_defaults_to_60s(self, vt_enricher):
        resp = _make_response(429, headers={})
        before = time.time()

        with patch("enrichers.virustotal.requests.get", return_value=resp):
            result = vt_enricher.enrich("evil.example.com", "domain")

        assert result["deferred"] is True
        assert result["retry_after"] >= before + 59  # allow 1s tolerance

    def test_preemptive_deferral_when_quota_exhausted(self, vt_enricher):
        """After quota is exhausted, subsequent calls defer without making an HTTP request."""
        reset_ts = str(time.time() + 300)
        resp_429 = _make_response(429, headers={"x-ratelimit-reset": reset_ts})

        with patch("enrichers.virustotal.requests.get", return_value=resp_429) as mock_get:
            # First call: gets 429, sets internal rate-limit state
            result1 = vt_enricher.enrich("8.8.8.8", "ip")
            assert result1["deferred"] is True
            assert mock_get.call_count == 1

            # Second call: should be deferred pre-emptively, no HTTP request
            result2 = vt_enricher.enrich("1.1.1.1", "ip")
            assert result2["deferred"] is True
            assert result2["ioc_value"] == "1.1.1.1"
            assert mock_get.call_count == 1  # no new request

    def test_deferral_clears_after_reset_time(self, vt_enricher):
        """After the reset window passes, requests should go through again."""
        reset_ts = str(time.time() - 1)  # already expired
        vt_enricher._remaining = 0
        vt_enricher._reset_time = float(reset_ts)

        body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 3}}}}
        resp = _make_response(200, body, {"x-ratelimit-remaining": "10", "x-ratelimit-reset": "9999999999"})

        with patch("enrichers.virustotal.requests.get", return_value=resp):
            result = vt_enricher.enrich("example.com", "domain")

        assert result["found"] is True
        assert "deferred" not in result

    def test_remaining_header_updates_state(self, vt_enricher):
        """Rate limit state tracks the remaining header across calls."""
        body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 1, "undetected": 0}}}}
        reset_ts = str(time.time() + 300)

        resp_with_1 = _make_response(200, body, {"x-ratelimit-remaining": "1", "x-ratelimit-reset": reset_ts})
        resp_with_0 = _make_response(200, body, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": reset_ts})

        with patch("enrichers.virustotal.requests.get", side_effect=[resp_with_1, resp_with_0]):
            # First call: remaining=1
            vt_enricher.enrich("8.8.8.8", "ip")
            assert vt_enricher._remaining == 1

            # Second call: remaining=0
            vt_enricher.enrich("1.1.1.1", "ip")
            assert vt_enricher._remaining == 0

        # Next call should be deferred (remaining=0, reset in future)
        with patch("enrichers.virustotal.requests.get") as mock_get:
            result = vt_enricher.enrich("2.2.2.2", "ip")
            assert result["deferred"] is True
            mock_get.assert_not_called()

    def test_full_deferral_lifecycle(self, vt_enricher):
        """E2E: normal call -> quota exhausted -> deferred -> reset expires -> normal call."""
        reset_ts = time.time() + 0.1  # resets very soon
        body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "suspicious": 0, "harmless": 40, "undetected": 2}}}}

        resp_ok = _make_response(200, body, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset_ts)})
        resp_after = _make_response(200, body, {"x-ratelimit-remaining": "10", "x-ratelimit-reset": "9999999999"})

        with patch("enrichers.virustotal.requests.get", return_value=resp_ok) as mock_get:
            # Step 1: successful call, but remaining drops to 0
            r1 = vt_enricher.enrich("8.8.8.8", "ip")
            assert r1["found"] is True
            assert mock_get.call_count == 1

            # Step 2: next call is deferred (quota exhausted)
            r2 = vt_enricher.enrich("1.1.1.1", "ip")
            assert r2["deferred"] is True
            assert mock_get.call_count == 1

        # Step 3: wait for reset window to pass
        time.sleep(0.15)

        with patch("enrichers.virustotal.requests.get", return_value=resp_after):
            # Step 4: call goes through again
            r3 = vt_enricher.enrich("2.2.2.2", "ip")
            assert r3["found"] is True
            assert "deferred" not in r3

    def test_unsupported_ioc_type_skipped(self, vt_enricher):
        result = vt_enricher.enrich("some-value", "url")
        assert result == {"skipped": True, "reason": "unsupported type: url"}

    def test_connection_error_returns_error_dict(self, vt_enricher):
        import requests as req
        with patch("enrichers.virustotal.requests.get", side_effect=req.ConnectionError):
            result = vt_enricher.enrich("8.8.8.8", "ip")
        assert result["error"] == "connection_failed"

    def test_timeout_returns_error_dict(self, vt_enricher):
        import requests as req
        with patch("enrichers.virustotal.requests.get", side_effect=req.Timeout):
            result = vt_enricher.enrich("8.8.8.8", "ip")
        assert result["error"] == "timeout"

    def test_404_returns_not_found(self, vt_enricher):
        resp = _make_response(404)
        with patch("enrichers.virustotal.requests.get", return_value=resp):
            result = vt_enricher.enrich("nonexistent-hash", "sha256")
        assert result == {"found": False}
