# Agent (SOC Triage Agent)

## Overview

The agent module (`src/agent.py`) is the core of ASSIST's agentic triage pipeline. It uses Claude (via the Anthropic API) in a tool-use loop to autonomously triage Wazuh security alerts. The agent extracts IOCs, enriches them through VirusTotal and WHOIS/RDAP lookups, makes a severity assessment, and creates Jira tickets for alerts that require analyst attention.

## How It Works

The agent follows an agentic loop pattern:

1. A Wazuh alert is serialized to JSON and sent to Claude as a user message, along with a system prompt that defines the triage workflow.
2. Claude analyzes the alert and decides which tools to call (e.g., `extract_iocs`, `virustotal_lookup`, `whois_lookup`, `create_jira_ticket`).
3. The `ToolDispatcher` executes the requested tool and returns the result to Claude.
4. Claude processes the tool results and either calls more tools or ends the conversation with a triage verdict.
5. The loop continues until Claude issues an `end_turn` stop reason.

All API calls and tool executions are offloaded to threads via `asyncio.to_thread()` to allow concurrent processing of multiple alerts.

## Key Classes and Functions

### `ToolDispatcher`

Routes tool calls from Claude to the appropriate enricher or service.

| Method | Description |
|---|---|
| `__init__()` | Initializes IOC extractor, WHOIS enricher, and Jira builder. Conditionally initializes VirusTotal if `VT_API_KEY` is set. |
| `dispatch(tool_name, tool_input)` | Executes the named tool with the given input dict. Returns a JSON string. Raises `UnknownToolError` for unrecognized tools and `ToolExecutionError` for failures. |
| `_handle_extract_iocs(tool_input)` | Delegates to `IOCExtractor.extract()`. |
| `_handle_virustotal(tool_input)` | Delegates to `VirusTotalEnricher.enrich()`. Returns an error dict if VT is not configured. |
| `_handle_whois(tool_input)` | Delegates to `WhoIsEnricher.enrich()`. |
| `_handle_jira(tool_input)` | Delegates to `JiraTicketBuilder.create_ticket()`. |

### `run_agent_loop(alert, worker_id)`

An `async` function that runs a complete triage loop for a single alert. It creates an Anthropic client, builds the initial message, and iterates until Claude finishes.

| Parameter | Type | Description |
|---|---|---|
| `alert` | `dict` | A single Wazuh alert JSON object. |
| `worker_id` | `int` | Identifier for logging which worker is processing the alert. |

### Tool Definitions

Four tools are defined for Claude's tool-use interface:

| Tool Name | Purpose | Required Parameters |
|---|---|---|
| `extract_iocs` | Extract IOCs from a raw alert | `alert_json` (object) |
| `virustotal_lookup` | Query VirusTotal for threat intel | `ioc_value` (string), `ioc_type` (enum: ip, domain, sha256, md5) |
| `whois_lookup` | WHOIS/RDAP ownership lookup | `ioc_value` (string), `ioc_type` (enum: ip, domain) |
| `create_jira_ticket` | Create a Jira ticket for actionable alerts | `summary`, `description`, `priority`, `recommended_actions`, `labels` |

## System Prompt and Triage Logic

The system prompt instructs Claude to:

1. Extract IOCs from the alert.
2. Investigate each IOC with VirusTotal and WHOIS.
3. Synthesize findings considering detection counts, ownership data, alert rule level, and log context.
4. Create a Jira ticket if the alert is malicious/suspicious, or explain why it is benign.

Priority guidelines are embedded in the prompt:
- **Critical**: active exploitation, confirmed malware (>10 VT engines), data exfiltration.
- **High**: suspicious outbound connections to flagged IPs/domains, known-bad hashes.
- **Medium**: unusual activity warranting investigation without confirmed malice.
- **Low**: policy violations, informational alerts needing documentation.

## Configuration

| Variable | Required | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | Yes | API key for the Anthropic Claude API. |
| `VT_API_KEY` | No | VirusTotal API key. If unset, VT lookups return an error dict but do not crash. |

### Constants

| Constant | Value | Description |
|---|---|---|
| `MODEL` | `"claude-sonnet-4-6"` | The Claude model used for triage. |
| `MAX_TOKENS` | `2048` | Maximum response tokens per API call. |

## Dependencies

- `anthropic` -- Anthropic Python SDK for Claude API access.
- `asyncio` -- Async event loop for concurrent alert processing.
- Internal modules: `IOCExtractor`, `VirusTotalEnricher`, `WhoIsEnricher`, `JiraTicketBuilder`.
- Custom exceptions: `ToolExecutionError`, `UnknownToolError`.

## Usage Example

```python
import asyncio
from agent import run_agent_loop

alert = {
    "rule": {"level": 12, "description": "Suspicious outbound connection"},
    "data": {"srcip": "203.0.113.5"},
    "full_log": "Connection to 198.51.100.1 on port 443..."
}

asyncio.run(run_agent_loop(alert, worker_id=0))
```
