import os
from base64 import b64encode
import requests

_SEVERITY_MAP = {
    "critical": "Highest",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
}

_SECTION_KEYS = (
    "SUMMARY", "SEVERITY", "DESCRIPTION",
    "AFFECTED_SYSTEMS", "IOCS", "RECOMMENDED_ACTIONS",
)


def _parse_claude_output(text: str) -> dict:
    """Parse Claude's labeled-section output into a plain dict."""
    sections = {}
    current_key = None
    current_lines = []

    for line in text.splitlines():
        matched = False
        for key in _SECTION_KEYS:
            if line.startswith(f"{key}:"):
                if current_key:
                    sections[current_key] = "\n".join(current_lines).strip()
                current_key = key
                current_lines = [line[len(key) + 1:].strip()]
                matched = True
                break
        if not matched and current_key:
            current_lines.append(line)

    if current_key:
        sections[current_key] = "\n".join(current_lines).strip()

    return sections


class JiraTicketBuilder:
    def __init__(self):
        self.jira_url = os.getenv("JIRA_URL", "").rstrip("/")
        self.project_key = os.getenv("JIRA_PROJECT")
        self.email = os.getenv("JIRA_EMAIL")
        self.api_token = os.getenv("JIRA_API_TOKEN")
        self._can_post = all([self.jira_url, self.project_key, self.email, self.api_token])

    def build(self, claude_output: str, enriched_context: dict) -> dict:
        """Build a Jira ticket dict from Claude's structured output and enrichment data."""
        sections = _parse_claude_output(claude_output)
        severity_key = sections.get("SEVERITY", "medium").lower()

        return {
            "summary": sections.get("SUMMARY", "Wazuh Security Alert"),
            "description": self._format_description(sections, enriched_context),
            "priority": _SEVERITY_MAP.get(severity_key, "Medium"),
            "labels": self._build_labels(enriched_context),
        }

    def _format_description(self, sections: dict, enriched_context: dict) -> str:
        parts = []

        if desc := sections.get("DESCRIPTION"):
            parts.append(f"*Incident Description*\n{desc}\n")

        if enriched_context:
            rows = ["||IOC||Type||VT Detections||WhoIs Org||"]
            for ioc, data in enriched_context.items():
                ioc_type = data.get("type", "unknown")
                vt = data.get("virustotal", {})
                who = data.get("whois", {})

                if vt.get("found"):
                    total = vt['malicious'] + vt['harmless'] + vt['undetected'] + vt['suspicious']
                    vt_str = f"{vt['malicious']}/{total} engines"
                elif vt.get("skipped"):
                    vt_str = "skipped"
                else:
                    vt_str = "not found"

                who_str = who.get("org") or who.get("registrar") or "N/A"
                rows.append(f"|{ioc}|{ioc_type}|{vt_str}|{who_str}|")

            parts.append("*IOC Enrichment*\n" + "\n".join(rows) + "\n")

        if systems := sections.get("AFFECTED_SYSTEMS"):
            parts.append(f"*Affected Systems*\n{systems}\n")

        if iocs := sections.get("IOCS"):
            parts.append(f"*Confirmed IOCs*\n{iocs}\n")

        if actions := sections.get("RECOMMENDED_ACTIONS"):
            parts.append(f"*Recommended Actions*\n{actions}\n")

        return "\n".join(parts)

    def _build_labels(self, enriched_context: dict) -> list:
        labels = {"wazuh-alert"}
        for ioc, data in enriched_context.items():
            if data.get("virustotal", {}).get("malicious", 0) > 0:
                labels.add("confirmed-malicious")
            if ioc_type := data.get("type"):
                labels.add(f"ioc-{ioc_type}")
        return sorted(labels)

    def post(self, ticket: dict) -> dict | None:
        """POST the ticket to Jira. Returns the response dict or None if not configured."""
        if not self._can_post:
            return None

        token = b64encode(f"{self.email}:{self.api_token}".encode()).decode()
        headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }
        payload = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": ticket["summary"],
                "description": ticket["description"],
                "issuetype": {"name": "Email request"},
                "priority": {"name": ticket["priority"]},
                "labels": ticket["labels"],
            }
        }

        resp = requests.post(
            f"{self.jira_url}/rest/api/2/issue",
            json=payload,
            headers=headers,
            timeout=15,
        )
        resp.raise_for_status()
        return resp.json()
