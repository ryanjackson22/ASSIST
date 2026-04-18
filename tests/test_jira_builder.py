import pytest
from unittest.mock import patch, MagicMock
from jira_builder import JiraTicketBuilder, VALID_ISSUETYPES
from exceptions import UnknownIssueTypeError


class TestJiraTicketBuilder:
    def test_create_ticket_no_credentials(self):
        """Without Jira env vars, ticket is skipped (not posted)."""
        builder = JiraTicketBuilder()
        result = builder.create_ticket(
            summary="Test alert",
            description="Something bad happened",
            priority="High",
            issuetype="Security Incident",
            recommended_actions="Block the IP",
            labels=["wazuh-alert", "ioc-ip"],
        )
        assert result["status"] == "skipped"
        assert "not configured" in result["reason"]
        assert result["ticket_payload"]["summary"] == "Test alert"
        assert result["ticket_payload"]["priority"] == "High"
        assert result["ticket_payload"]["issuetype"] == "Security Incident"

    def test_priority_mapping(self):
        builder = JiraTicketBuilder()
        for priority, expected in [
            ("Critical", "Highest"),
            ("High", "High"),
            ("Medium", "Medium"),
            ("Low", "Low"),
        ]:
            result = builder.create_ticket(
                summary="Test",
                description="Desc",
                priority=priority,
                issuetype="Suspicious Activity",
                recommended_actions="Actions",
            )
            assert result["ticket_payload"]["priority"] == expected

    def test_invalid_issuetype_raises(self):
        builder = JiraTicketBuilder()
        with pytest.raises(UnknownIssueTypeError) as exc_info:
            builder.create_ticket(
                summary="Test",
                description="Desc",
                priority="Medium",
                issuetype="Email request",
                recommended_actions="Actions",
            )
        assert exc_info.value.issuetype == "Email request"
        assert exc_info.value.valid == VALID_ISSUETYPES

    def test_all_valid_issuetypes_accepted(self):
        builder = JiraTicketBuilder()
        for it in VALID_ISSUETYPES:
            result = builder.create_ticket(
                summary="Test",
                description="Desc",
                priority="Medium",
                issuetype=it,
                recommended_actions="Actions",
            )
            assert result["ticket_payload"]["issuetype"] == it

    def test_format_description(self):
        builder = JiraTicketBuilder()
        desc = builder._format_description(
            "Suspicious outbound traffic detected",
            "1. Block IP\n2. Review logs",
        )
        assert "*Incident Description*" in desc
        assert "Suspicious outbound traffic detected" in desc
        assert "*Recommended Actions*" in desc
        assert "Block IP" in desc

    def test_default_labels(self):
        builder = JiraTicketBuilder()
        result = builder.create_ticket(
            summary="Test",
            description="Desc",
            priority="Medium",
            issuetype="Policy Violation",
            recommended_actions="Actions",
            labels=None,
        )
        assert result["ticket_payload"]["labels"] == ["wazuh-alert"]

    @patch.dict("os.environ", {
        "JIRA_URL": "https://test.atlassian.net",
        "JIRA_PROJECT": "SOC",
        "JIRA_EMAIL": "test@example.com",
        "JIRA_API_TOKEN": "fake-token",
    })
    @patch("jira_builder.requests.post")
    def test_post_with_credentials(self, mock_post):
        mock_resp = MagicMock()
        mock_resp.status_code = 201
        mock_resp.json.return_value = {"key": "SOC-123"}
        mock_resp.raise_for_status = MagicMock()
        mock_post.return_value = mock_resp

        builder = JiraTicketBuilder()
        result = builder.create_ticket(
            summary="Malicious IP detected",
            description="Outbound connection to C2",
            priority="Critical",
            issuetype="Security Incident",
            recommended_actions="Block immediately",
            labels=["wazuh-alert", "confirmed-malicious"],
        )

        assert result["status"] == "created"
        assert result["key"] == "SOC-123"
        assert "SOC-123" in result["url"]

        # Verify the POST payload
        call_kwargs = mock_post.call_args
        payload = call_kwargs.kwargs.get("json") or call_kwargs[1].get("json")
        fields = payload["fields"]
        assert fields["project"]["key"] == "SOC"
        assert fields["summary"] == "Malicious IP detected"
        assert fields["priority"]["name"] == "Highest"
        assert fields["issuetype"]["name"] == "Security Incident"
        assert "confirmed-malicious" in fields["labels"]
