"""Centralized configuration backed by environment variables."""
import os


class _Config:
    # Anthropic / Agent
    @property
    def anthropic_api_key(self) -> str | None:
        return os.getenv("ANTHROPIC_API_KEY")

    @property
    def model(self) -> str:
        return os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")

    @property
    def max_tokens(self) -> int:
        return int(os.getenv("ANTHROPIC_MAX_TOKENS", "2048"))

    # VirusTotal
    @property
    def vt_api_key(self) -> str | None:
        return os.getenv("VT_API_KEY")

    @property
    def vt_base_url(self) -> str:
        return os.getenv("VT_BASE_URL", "https://www.virustotal.com/api/v3")

    @property
    def vt_timeout(self) -> int:
        return int(os.getenv("VT_TIMEOUT", "10"))

    @property
    def vt_rate_limit_fallback_seconds(self) -> int:
        return int(os.getenv("VT_RATE_LIMIT_FALLBACK_SECONDS", "60"))

    # Jira
    @property
    def jira_url(self) -> str:
        return os.getenv("JIRA_URL", "").rstrip("/")

    @property
    def jira_project(self) -> str | None:
        return os.getenv("JIRA_PROJECT")

    @property
    def jira_email(self) -> str | None:
        return os.getenv("JIRA_EMAIL")

    @property
    def jira_api_token(self) -> str | None:
        return os.getenv("JIRA_API_TOKEN")

    @property
    def jira_issuetype(self) -> str:
        return os.getenv("JIRA_ISSUETYPE", "Email request")

    @property
    def jira_default_label(self) -> str:
        return os.getenv("JIRA_DEFAULT_LABEL", "wazuh-alert")

    @property
    def jira_timeout(self) -> int:
        return int(os.getenv("JIRA_TIMEOUT", "15"))

    # WhoIs / RDAP
    @property
    def rdap_base_url(self) -> str:
        return os.getenv("RDAP_BASE_URL", "https://rdap.arin.net/registry/ip")

    @property
    def whois_timeout(self) -> int:
        return int(os.getenv("WHOIS_TIMEOUT", "10"))

    # Retry / backoff (applies to all external HTTP calls)
    @property
    def retry_max_attempts(self) -> int:
        return int(os.getenv("RETRY_MAX_ATTEMPTS", "3"))

    @property
    def retry_base_delay(self) -> float:
        return float(os.getenv("RETRY_BASE_DELAY", "1.0"))

    @property
    def retry_max_delay(self) -> float:
        return float(os.getenv("RETRY_MAX_DELAY", "30.0"))

    # Anthropic SDK transport-level retries / timeout
    @property
    def anthropic_max_retries(self) -> int:
        return int(os.getenv("ANTHROPIC_MAX_RETRIES", "2"))

    @property
    def anthropic_timeout(self) -> float:
        return float(os.getenv("ANTHROPIC_TIMEOUT", "60.0"))

    # Alert Monitor
    @property
    def agent_workers(self) -> int:
        return int(os.getenv("AGENT_WORKERS", "2"))

    @property
    def monitor_poll_interval(self) -> int:
        return int(os.getenv("MONITOR_POLL_INTERVAL", "5"))

    @property
    def monitor_debounce(self) -> float:
        return float(os.getenv("MONITOR_DEBOUNCE", "0.1"))


config = _Config()
