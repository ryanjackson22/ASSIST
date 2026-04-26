import json
import asyncio
import traceback
from anthropic import Anthropic

from config import config
from enrichers import IOCExtractor, VirusTotalEnricher, WhoIsEnricher
from jira_builder import JiraTicketBuilder, VALID_ISSUETYPES
from exceptions import ToolExecutionError, UnknownToolError

SYSTEM_PROMPT = """You are a SOC triage agent. You receive a single Wazuh security alert and must \
determine whether it is malicious or requires analyst attention.

Follow this workflow:
1. Call extract_iocs (no arguments — it operates on the current alert) to identify indicators of compromise.
2. For each IOC returned, investigate it using virustotal_lookup and whois_lookup.
3. Synthesize your findings — consider VirusTotal detection counts, WhoIs ownership, \
the alert rule level, and any contextual clues in the log.
4. Make a triage decision:
   - If the alert is MALICIOUS or REQUIRES ATTENTION: call create_jira_ticket with your findings.
   - If the alert is BENIGN: respond with a brief explanation of why no action is needed.

Priority guidelines for Jira tickets:
- Critical: active exploitation, confirmed malware with high VT detections (>10 engines), data exfiltration
- High: suspicious outbound connections to flagged IPs/domains, known-bad hashes
- Medium: unusual activity that warrants investigation but no confirmed malice
- Low: policy violations, informational alerts that need documentation

Issuetype guidelines (pick exactly one per ticket):
- Security Incident: confirmed malicious / active threat — high VT detections, C2 traffic, \
lateral movement, data exfiltration, known-bad hashes in use. Usually pairs with Critical/High.
- Suspicious Activity: warrants investigation but no confirmed malice — unusual patterns, \
moderate VT detections, unexplained behavior. Usually pairs with Medium.
- Threat Intel Match: an IOC has a reputation hit (VT/WhoIs flagged) but the alert itself is \
low-severity or the IOC is not yet confirmed in active use. Reporting-friendly bucket.
- Policy Violation: compliance or informational — unauthorized software, policy breach, \
no threat signal. Usually pairs with Low.

Always provide clear, actionable recommended_actions in your tickets.

If a virustotal_lookup returns a response with "deferred": true, the VirusTotal API rate limit \
has been reached. Do NOT retry it immediately. Instead:
- Continue with other enrichment tools (whois_lookup, extract_iocs) and other IOCs.
- After you have completed all other available enrichment, retry any deferred \
virustotal_lookup calls (the response includes the ioc_value and ioc_type to retry).
- If the retry is still deferred, proceed with your triage decision using the information \
you have — note that VT data was unavailable due to rate limiting.

If any tool returns a response containing "retryable": true (e.g. connection_failed, timeout, \
or a transient lookup failure), the underlying service had a transient problem that already \
exhausted code-level retries. Do NOT retry it back-to-back. Instead:
- Move on to other tools and other IOCs first.
- After all other enrichment is complete, retry the failed call ONCE.
- If it fails again, proceed with triage using the information you have and note the gap \
in your ticket description."""

TOOL_DEFINITIONS = [
    {
        "name": "extract_iocs",
        "description": (
            "Extract indicators of compromise (IPs, domains, SHA256, MD5 hashes) "
            "from the Wazuh alert currently under triage. Takes no arguments — "
            "the alert is supplied by the runtime. Returns a list of IOCs with their types."
        ),
        "input_schema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "virustotal_lookup",
        "description": (
            "Query VirusTotal for threat intelligence on an IOC. "
            "Returns detection stats (malicious, suspicious, harmless, undetected engine counts). "
            "Supports IPs, domains, SHA256, and MD5 hashes."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "ioc_value": {
                    "type": "string",
                    "description": "The IOC value (IP address, domain, SHA256 or MD5 hash).",
                },
                "ioc_type": {
                    "type": "string",
                    "enum": ["ip", "domain", "sha256", "md5"],
                    "description": "The type of the IOC.",
                },
            },
            "required": ["ioc_value", "ioc_type"],
        },
    },
    {
        "name": "whois_lookup",
        "description": (
            "Perform a WhoIs/RDAP lookup on an IP or domain. "
            "Returns ownership, organization, country, and registration info."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "ioc_value": {
                    "type": "string",
                    "description": "The IP address or domain to look up.",
                },
                "ioc_type": {
                    "type": "string",
                    "enum": ["ip", "domain"],
                    "description": "The type of the IOC.",
                },
            },
            "required": ["ioc_value", "ioc_type"],
        },
    },
    {
        "name": "create_jira_ticket",
        "description": (
            "Create a Jira ticket for a malicious or suspicious alert. "
            "Only call this if the alert requires analyst attention."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "string",
                    "description": "A concise ticket title describing the incident.",
                },
                "description": {
                    "type": "string",
                    "description": "Detailed description of the alert, triage findings, and IOC enrichment results.",
                },
                "priority": {
                    "type": "string",
                    "enum": ["Critical", "High", "Medium", "Low"],
                    "description": "Ticket priority based on severity assessment.",
                },
                "issuetype": {
                    "type": "string",
                    "enum": list(VALID_ISSUETYPES),
                    "description": (
                        "Classification bucket for the ticket. "
                        "Security Incident: confirmed malicious/active threat. "
                        "Suspicious Activity: warrants investigation, no confirmed malice. "
                        "Threat Intel Match: IOC reputation hit without confirmed active use. "
                        "Policy Violation: compliance/informational — no threat signal."
                    ),
                },
                "recommended_actions": {
                    "type": "string",
                    "description": "Prioritized list of response steps for the analyst.",
                },
                "labels": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Labels for the ticket (e.g., 'wazuh-alert', 'confirmed-malicious', 'ioc-ip').",
                },
            },
            "required": ["summary", "description", "priority", "issuetype", "recommended_actions", "labels"],
        },
    },
]


class ToolDispatcher:
    """Maps tool names to existing enricher/Jira logic.

    The dispatcher holds the alert currently being triaged so tools like
    extract_iocs don't have to be passed the (potentially huge) JSON blob
    as a tool argument — the model has been observed dropping it.
    """

    def __init__(self, current_alert: dict | None = None):
        self._current_alert = current_alert
        self._ioc_extractor = IOCExtractor()
        self._whois = WhoIsEnricher()
        self._jira = JiraTicketBuilder()

        self._vt = None
        if config.vt_api_key:
            try:
                self._vt = VirusTotalEnricher()
                print("  [tools] VirusTotal: enabled")
            except Exception as e:
                print(f"  [tools] VirusTotal: disabled ({e})")
        else:
            print("  [tools] VirusTotal: disabled (VT_API_KEY not set)")

    def dispatch(self, tool_name: str, tool_input: dict) -> str:
        """Execute a tool and return JSON string result."""
        try:
            if tool_name == "extract_iocs":
                result = self._handle_extract_iocs(tool_input)
            elif tool_name == "virustotal_lookup":
                result = self._handle_virustotal(tool_input)
            elif tool_name == "whois_lookup":
                result = self._handle_whois(tool_input)
            elif tool_name == "create_jira_ticket":
                result = self._handle_jira(tool_input)
            else:
                raise UnknownToolError(tool_name)
        except ToolExecutionError:
            raise
        except Exception as e:
            raise ToolExecutionError(tool_name, e) from e

        return json.dumps(result)

    def _handle_extract_iocs(self, tool_input: dict) -> list:
        # Prefer the alert bound to the dispatcher; fall back to a passed-in
        # alert_json if the model insists on supplying one (back-compat).
        alert_json = tool_input.get("alert_json") or self._current_alert
        if alert_json is None:
            raise ValueError(
                "No alert available for IOC extraction "
                "(dispatcher was constructed without current_alert)."
            )
        iocs = self._ioc_extractor.extract([alert_json])
        return [{"value": v, "type": t} for v, t in iocs]

    def _handle_virustotal(self, tool_input: dict) -> dict:
        if not self._vt:
            return {"error": "VirusTotal not configured (VT_API_KEY not set)"}
        return self._vt.enrich(tool_input["ioc_value"], tool_input["ioc_type"])

    def _handle_whois(self, tool_input: dict) -> dict:
        return self._whois.enrich(tool_input["ioc_value"], tool_input["ioc_type"])

    def _handle_jira(self, tool_input: dict) -> dict:
        return self._jira.create_ticket(
            summary=tool_input["summary"],
            description=tool_input["description"],
            priority=tool_input["priority"],
            issuetype=tool_input["issuetype"],
            recommended_actions=tool_input["recommended_actions"],
            labels=tool_input.get("labels", [config.jira_default_label]),
        )


async def run_agent_loop(alert: dict, worker_id: int) -> None:
    """Run a full agentic triage loop for a single alert."""
    client = Anthropic(
        api_key=config.anthropic_api_key,
        max_retries=config.anthropic_max_retries,
        timeout=config.anthropic_timeout,
    )
    dispatcher = ToolDispatcher(current_alert=alert)

    alert_text = json.dumps(alert, indent=2)
    messages = [
        {"role": "user", "content": f"Triage this Wazuh security alert:\n\n{alert_text}"}
    ]

    print(f"\n  [worker-{worker_id}] Starting triage for alert: "
          f"{alert.get('rule', {}).get('description', 'unknown')}")

    while True:
        response = await asyncio.to_thread(
            client.messages.create,
            model=config.model,
            max_tokens=config.max_tokens,
            system=SYSTEM_PROMPT,
            tools=TOOL_DEFINITIONS,
            messages=messages,
        )

        # Collect assistant content blocks
        assistant_content = response.content

        # Process any text blocks
        for block in assistant_content:
            if block.type == "text" and block.text.strip():
                print(f"  [worker-{worker_id}] Claude: {block.text[:200]}")

        # If no tool use, we're done
        if response.stop_reason == "end_turn":
            print(f"  [worker-{worker_id}] Triage complete.")
            break

        # Append assistant message
        messages.append({"role": "assistant", "content": assistant_content})

        # Execute tool calls and build tool results
        tool_results = []
        for block in assistant_content:
            if block.type == "tool_use":
                print(f"  [worker-{worker_id}] Calling tool: {block.name}")
                try:
                    result = await asyncio.to_thread(
                        dispatcher.dispatch, block.name, block.input
                    )
                except ToolExecutionError as e:
                    print(f"  [worker-{worker_id}] Tool error: {e}")
                    result = json.dumps({"error": str(e)})
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": result,
                })

        messages.append({"role": "user", "content": tool_results})
