# Jira Ticket Builder

## Overview

The Jira ticket builder (`src/jira_builder.py`) creates Jira issues from triage findings. When the agent determines that a Wazuh alert is malicious or requires analyst attention, it calls this module to post a structured incident ticket to a Jira project via the REST API v2.

If Jira credentials are not configured, the builder gracefully degrades by returning the ticket payload without posting, allowing the pipeline to run in a "dry run" mode.

## How It Works

1. On instantiation, `JiraTicketBuilder` reads four required environment variables (via `src/config.py`) for Jira connectivity. If any are missing, the builder marks itself as unable to post (`_can_post = False`).
2. When `create_ticket()` is called, it:
   - Formats the description by combining the incident description and recommended actions into a Jira-markup string.
   - Maps the agent's priority label (Critical/High/Medium/Low) to Jira's priority names using `_PRIORITY_MAP`.
   - Calls `post()` to submit the ticket.
3. If Jira is configured, `post()` sends a POST request to `/rest/api/2/issue` with Basic authentication (base64-encoded email:token) through the shared `request_with_retry` helper in `src/retry.py`, which applies exponential backoff to transient failures.
4. If Jira is not configured, `create_ticket()` returns a `"skipped"` status along with the full ticket payload for logging or debugging.

## Key Classes and Functions

### `JiraTicketBuilder`

| Method | Description |
|---|---|
| `__init__()` | Reads Jira configuration from environment variables. Sets `_can_post` flag. |
| `create_ticket(summary, description, priority, issuetype, recommended_actions, labels)` | Main entry point. Validates `issuetype` against `VALID_ISSUETYPES`, then builds, formats, and posts a ticket. Raises `UnknownIssueTypeError` on an invalid issuetype. Returns a status dict. |
| `_format_description(description, recommended_actions)` | Combines the incident description and recommended actions into Jira wiki markup with bold headers. |
| `post(ticket)` | Sends the ticket to Jira via REST API. Returns the response JSON on success, or `None` if credentials are not configured. |

### `VALID_ISSUETYPES`

Module-level tuple of issuetype names the agent is allowed to use. Any other value passed to `create_ticket()` raises `UnknownIssueTypeError` before an API call is made — this guarantees tickets never fall back to `"Email request"` or any other unapproved bucket.

| Issuetype | When to use |
|---|---|
| `"Security Incident"` | Confirmed malicious / active threat (high VT detections, C2, lateral movement, exfiltration). |
| `"Suspicious Activity"` | Warrants investigation, no confirmed malice. |
| `"Threat Intel Match"` | IOC reputation hit (VT/WhoIs flagged) without confirmed active use. |
| `"Policy Violation"` | Compliance / informational — no threat signal. |

The same list is imported by `src/agent.py` and used as the `enum` for the `issuetype` field in the `create_jira_ticket` tool schema, so there is a single source of truth.

### `_PRIORITY_MAP`

Maps agent priority strings to Jira priority names:

| Agent Priority | Jira Priority |
|---|---|
| `"Critical"` | `"Highest"` |
| `"High"` | `"High"` |
| `"Medium"` | `"Medium"` |
| `"Low"` | `"Low"` |

Unmapped priorities default to `"Medium"`.

## Inputs and Outputs

### Inputs (`create_ticket`)

| Parameter | Type | Required | Description |
|---|---|---|---|
| `summary` | `str` | Yes | Concise ticket title describing the incident. |
| `description` | `str` | Yes | Detailed description of the alert and triage findings. |
| `priority` | `str` | Yes | One of `"Critical"`, `"High"`, `"Medium"`, `"Low"`. |
| `issuetype` | `str` | Yes | One of `VALID_ISSUETYPES`. Invalid values raise `UnknownIssueTypeError`. |
| `recommended_actions` | `str` | Yes | Prioritized response steps for the analyst. |
| `labels` | `list[str]` | No | Labels for the ticket. Defaults to `["wazuh-alert"]`. |

### Outputs

**Ticket created successfully:**
```json
{
  "status": "created",
  "key": "SOC-1234",
  "url": "https://yourorg.atlassian.net/browse/SOC-1234"
}
```

**Jira not configured (dry run):**
```json
{
  "status": "skipped",
  "reason": "Jira credentials not configured",
  "ticket_payload": {
    "summary": "Suspicious outbound connection to known C2 server",
    "description": "*Incident Description*\n...\n\n*Recommended Actions*\n...\n",
    "priority": "High",
    "labels": ["wazuh-alert", "ioc-ip"],
    "issuetype": "Security Incident"
  }
}
```

## Configuration

All configuration is via environment variables (resolved through `src/config.py`):

| Variable | Required | Default | Description |
|---|---|---|---|
| `JIRA_URL` | Yes | -- | Base URL of your Jira instance (e.g., `https://yourorg.atlassian.net`). Trailing slashes are stripped. |
| `JIRA_PROJECT` | Yes | -- | Project key where tickets are created (e.g., `SOC`). |
| `JIRA_EMAIL` | Yes | -- | Email address for Jira API authentication. |
| `JIRA_API_TOKEN` | Yes | -- | Jira API token (used with Basic auth). |
| `JIRA_DEFAULT_LABEL` | No | `wazuh-alert` | Label applied when the caller does not pass a `labels` list. |
| `JIRA_TIMEOUT` | No | `15` | Per-request timeout (seconds) for the Jira REST call. |

If any of the first four variables are missing, the builder will not post to Jira but will still return the ticket payload.

## Jira API Details

- **Endpoint**: `POST /rest/api/2/issue`
- **Authentication**: Basic auth with base64-encoded `email:api_token`.
- **Issue type**: passed through from the `issuetype` parameter on `create_ticket()` (must be in `VALID_ISSUETYPES`).
- **Timeout**: `config.jira_timeout` (env var `JIRA_TIMEOUT`, default 15 seconds).
- **Retries**: The POST is wrapped by `request_with_retry` from `src/retry.py`, which retries transient HTTP and network errors with exponential backoff.

## Dependencies

- `requests` -- HTTP client for Jira API calls.
- `base64` -- Encoding credentials for Basic auth (standard library).
- Internal: `config` (env var resolution), `retry.request_with_retry` (transient-failure retry wrapper).

## Usage Example

```python
import os

os.environ["JIRA_URL"] = "https://yourorg.atlassian.net"
os.environ["JIRA_PROJECT"] = "SOC"
os.environ["JIRA_EMAIL"] = "soc-bot@yourorg.com"
os.environ["JIRA_API_TOKEN"] = "your-api-token"

from jira_builder import JiraTicketBuilder

builder = JiraTicketBuilder()
result = builder.create_ticket(
    summary="Suspicious outbound connection to known C2",
    description="Alert triggered by Wazuh rule 100002...",
    priority="High",
    issuetype="Security Incident",
    recommended_actions="1. Block IP at firewall\n2. Isolate host\n3. Investigate lateral movement",
    labels=["wazuh-alert", "ioc-ip", "confirmed-malicious"],
)
print(result)
# {"status": "created", "key": "SOC-1234", "url": "https://yourorg.atlassian.net/browse/SOC-1234"}
```
