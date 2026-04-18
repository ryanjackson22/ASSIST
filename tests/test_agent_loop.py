import json
import asyncio
from unittest.mock import patch, MagicMock, call
import pytest
from agent import run_agent_loop


def _make_response(content_blocks, stop_reason="end_turn"):
    """Build a mock Anthropic response object."""
    resp = MagicMock()
    resp.content = content_blocks
    resp.stop_reason = stop_reason
    return resp


def _text_block(text):
    block = MagicMock()
    block.type = "text"
    block.text = text
    return block


def _tool_use_block(tool_name, tool_input, tool_id="tool-1"):
    block = MagicMock()
    block.type = "tool_use"
    block.name = tool_name
    block.input = tool_input
    block.id = tool_id
    return block


class TestAgentLoopMalicious:
    def test_malicious_alert_creates_ticket(self, sample_alert_malicious):
        """Claude extracts IOCs, looks up VT, then creates a Jira ticket."""
        # Simulate 3 rounds of tool use + final end_turn
        responses = [
            # Round 1: Claude calls extract_iocs
            _make_response(
                [_tool_use_block("extract_iocs", {"alert_json": sample_alert_malicious}, "t1")],
                stop_reason="tool_use",
            ),
            # Round 2: Claude calls virustotal_lookup
            _make_response(
                [_tool_use_block("virustotal_lookup", {"ioc_value": "203.0.113.42", "ioc_type": "ip"}, "t2")],
                stop_reason="tool_use",
            ),
            # Round 3: Claude calls create_jira_ticket
            _make_response(
                [_tool_use_block("create_jira_ticket", {
                    "summary": "Malicious IP detected",
                    "description": "Outbound connection to C2",
                    "priority": "High",
                    "issuetype": "Security Incident",
                    "recommended_actions": "Block the IP",
                    "labels": ["wazuh-alert", "ioc-ip"],
                }, "t3")],
                stop_reason="tool_use",
            ),
            # Round 4: Claude finishes
            _make_response(
                [_text_block("Triage complete. Jira ticket created.")],
                stop_reason="end_turn",
            ),
        ]

        with patch("agent.Anthropic") as mock_anthropic_cls, \
             patch("agent.ToolDispatcher") as mock_dispatcher_cls:

            mock_client = MagicMock()
            mock_client.messages.create.side_effect = responses
            mock_anthropic_cls.return_value = mock_client

            mock_dispatcher = MagicMock()
            mock_dispatcher.dispatch.return_value = json.dumps({"status": "ok"})
            mock_dispatcher_cls.return_value = mock_dispatcher

            asyncio.run(run_agent_loop(sample_alert_malicious, worker_id=0))

            # Verify tools were called in order
            dispatch_calls = mock_dispatcher.dispatch.call_args_list
            assert len(dispatch_calls) == 3
            assert dispatch_calls[0][0][0] == "extract_iocs"
            assert dispatch_calls[1][0][0] == "virustotal_lookup"
            assert dispatch_calls[2][0][0] == "create_jira_ticket"


class TestAgentLoopBenign:
    def test_benign_alert_no_ticket(self, sample_alert_benign):
        """Claude extracts IOCs, finds nothing concerning, ends without ticket."""
        responses = [
            # Round 1: Claude calls extract_iocs
            _make_response(
                [_tool_use_block("extract_iocs", {"alert_json": sample_alert_benign}, "t1")],
                stop_reason="tool_use",
            ),
            # Round 2: Claude decides it's benign
            _make_response(
                [_text_block("This is a routine file integrity check on a private host. No action needed.")],
                stop_reason="end_turn",
            ),
        ]

        with patch("agent.Anthropic") as mock_anthropic_cls, \
             patch("agent.ToolDispatcher") as mock_dispatcher_cls:

            mock_client = MagicMock()
            mock_client.messages.create.side_effect = responses
            mock_anthropic_cls.return_value = mock_client

            mock_dispatcher = MagicMock()
            mock_dispatcher.dispatch.return_value = json.dumps([])
            mock_dispatcher_cls.return_value = mock_dispatcher

            asyncio.run(run_agent_loop(sample_alert_benign, worker_id=1))

            # Only extract_iocs was called — no Jira ticket
            dispatch_calls = mock_dispatcher.dispatch.call_args_list
            assert len(dispatch_calls) == 1
            assert dispatch_calls[0][0][0] == "extract_iocs"
            tool_names = [c[0][0] for c in dispatch_calls]
            assert "create_jira_ticket" not in tool_names


class TestAgentLoopNoIocs:
    def test_no_iocs_ends_early(self, sample_alert_no_iocs):
        """Claude extracts no IOCs and ends immediately."""
        responses = [
            _make_response(
                [_tool_use_block("extract_iocs", {"alert_json": sample_alert_no_iocs}, "t1")],
                stop_reason="tool_use",
            ),
            _make_response(
                [_text_block("No IOCs found in this alert. No further investigation needed.")],
                stop_reason="end_turn",
            ),
        ]

        with patch("agent.Anthropic") as mock_anthropic_cls, \
             patch("agent.ToolDispatcher") as mock_dispatcher_cls:

            mock_client = MagicMock()
            mock_client.messages.create.side_effect = responses
            mock_anthropic_cls.return_value = mock_client

            mock_dispatcher = MagicMock()
            mock_dispatcher.dispatch.return_value = json.dumps([])
            mock_dispatcher_cls.return_value = mock_dispatcher

            asyncio.run(run_agent_loop(sample_alert_no_iocs, worker_id=2))

            dispatch_calls = mock_dispatcher.dispatch.call_args_list
            assert len(dispatch_calls) == 1
            tool_names = [c[0][0] for c in dispatch_calls]
            assert "virustotal_lookup" not in tool_names
            assert "create_jira_ticket" not in tool_names
