import os
from base64 import b64encode
import requests

_PRIORITY_MAP = {
    "Critical": "Highest",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
}


class JiraTicketBuilder:
    def __init__(self):
        self.jira_url = os.getenv("JIRA_URL", "").rstrip("/")
        self.project_key = os.getenv("JIRA_PROJECT")
        self.email = os.getenv("JIRA_EMAIL")
        self.api_token = os.getenv("JIRA_API_TOKEN")
        self._can_post = all([self.jira_url, self.project_key, self.email, self.api_token])

    def create_ticket(
        self,
        summary: str,
        description: str,
        priority: str,
        recommended_actions: str,
        labels: list[str] | None = None,
    ) -> dict:
        """Create and post a Jira ticket from structured tool input.

        Returns a dict with the ticket key/URL or an error/status message.
        """
        if labels is None:
            labels = ["wazuh-alert"]

        full_description = self._format_description(description, recommended_actions)
        jira_priority = _PRIORITY_MAP.get(priority, "Medium")

        ticket = {
            "summary": summary,
            "description": full_description,
            "priority": jira_priority,
            "labels": labels,
        }

        result = self.post(ticket)
        if result:
            key = result.get("key", "unknown")
            return {
                "status": "created",
                "key": key,
                "url": f"{self.jira_url}/browse/{key}",
            }
        else:
            return {
                "status": "skipped",
                "reason": "Jira credentials not configured",
                "ticket_payload": ticket,
            }

    def _format_description(self, description: str, recommended_actions: str) -> str:
        parts = [f"*Incident Description*\n{description}\n"]
        if recommended_actions:
            parts.append(f"*Recommended Actions*\n{recommended_actions}\n")
        return "\n".join(parts)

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
