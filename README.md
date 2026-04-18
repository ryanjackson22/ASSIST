# ASSIST

Automated Security System for Incident Smart Triage – **Project Assist**

## Data Flow

```mermaid
flowchart TD
    A["/var/ossec/logs/alerts/alerts.json\n(Wazuh Security Alerts)"] -->|"New lines detected\n(1s polling)"| B["wazuh_monitor.sh\n(Entry Point, runs as sudo)"]
    B --> C["alert_monitor.py\n(FileChangeHandler)"]
    C -->|"Parse JSON lines\nenqueue individually"| Q["asyncio.Queue\n(alert backlog)"]

    Q -->|"Worker 0 pulls alert"| W0["Worker 0\n(agent loop)"]
    Q -->|"Worker 1 pulls alert"| W1["Worker 1\n(agent loop)"]
    Q -.->|"Worker N..."| WN["Worker N\n(configurable via AGENT_WORKERS)"]

    W0 --> AGENT
    W1 --> AGENT

    subgraph AGENT["Agentic Triage Loop (agent.py)"]
        direction TB
        S["Claude receives alert\n(claude-sonnet-4-6)"] -->|"tool_use"| T1["extract_iocs\n(ioc_extractor.py)"]
        T1 -->|"IOC list"| S
        S -->|"tool_use"| T2["virustotal_lookup\n(optional, VT_API_KEY)"]
        T2 -->|"detection stats"| S
        S -->|"tool_use"| T3["whois_lookup\n(RDAP + WhoIs)"]
        T3 -->|"ownership info"| S
        S -->|"If malicious/suspicious"| T4["create_jira_ticket\n(jira_builder.py)"]
        S -->|"If benign"| DONE["No ticket — log reason"]
    end

    T2 -->|"GET /api/v3/..."| VT[("VirusTotal API")]
    T3 -->|"IP lookup"| RDAP[("ARIN RDAP API")]
    T3 -->|"Domain lookup"| WHOIS[("WhoIs DB")]
    T4 -->|"POST /rest/api/2/issue"| JIRA[("Jira Cloud\nSOC Project Ticket")]

    style A fill:#f9d,stroke:#333
    style JIRA fill:#9df,stroke:#333
    style Q fill:#ffd,stroke:#333
    style S fill:#fd9,stroke:#333
    style VT fill:#ddd,stroke:#666
    style RDAP fill:#ddd,stroke:#666
    style WHOIS fill:#ddd,stroke:#666
```

### How It Works

1. **Monitor** — `wazuh_monitor.sh` launches `alert_monitor.py`, which polls Wazuh's `alerts.json` once per second (configurable via `MONITOR_POLL_INTERVAL`) for appended entries
2. **Enqueue** — Each parsed JSON alert is placed individually onto an `asyncio.Queue`
3. **Workers** — A configurable pool of async workers (default 2, set via `AGENT_WORKERS`) pull alerts from the queue
4. **Agentic Triage** — Each worker runs a Claude tool-use loop (`agent.py`). Claude drives the investigation:
   - Calls `extract_iocs` to find IPs, domains, and hashes in the alert
   - Calls `virustotal_lookup` and `whois_lookup` to enrich each IOC
   - Assesses whether the alert is malicious or benign
   - If malicious/suspicious: calls `create_jira_ticket` with summary, description, priority, **issuetype** (one of `Security Incident`, `Suspicious Activity`, `Threat Intel Match`, `Policy Violation`), recommended actions, and labels
   - If benign: logs the reason and moves on — no ticket created
5. **Concurrency** — Multiple alerts are processed in parallel by separate workers, with bounded concurrency to respect API rate limits

## Testing

### Prerequisites

Install project dependencies and pytest:

```bash
pip install anthropic requests python-whois pytest
```

### Running Tests

From the project root:

```bash
python -m pytest tests/ -v
```

No API keys are required — all external services (Claude, VirusTotal, WhoIs, Jira) are fully mocked.

#### Run a specific test file

```bash
python -m pytest tests/test_ioc_extractor.py -v
```

#### Run a single test

```bash
python -m pytest tests/test_jira_builder.py::TestJiraTicketBuilder::test_priority_mapping -v
```

### Test Suite Overview

| File | Scope | What it covers |
|------|-------|----------------|
| `test_ioc_extractor.py` | Unit | IP/domain/hash extraction, private IP filtering, deduplication |
| `test_jira_builder.py` | Unit | Priority mapping, description formatting, Jira API payload structure |
| `test_tool_dispatcher.py` | Unit + Integration | Tool routing, mocked enricher calls, error handling |
| `test_alert_monitor.py` | Unit | Alert enqueuing, JSON parsing, file truncation detection |
| `test_agent_loop.py` | End-to-end | Full agentic loop with mocked Claude API (malicious, benign, no-IOC flows) |

### Troubleshooting

**`ModuleNotFoundError: No module named 'anthropic'` (or `whois`)**
Project dependencies aren't installed. Run:
```bash
pip install anthropic requests python-whois
```

**`ModuleNotFoundError: No module named 'enrichers'`**
Tests rely on `src/` being on the Python path. Running with `python -m pytest` from the project root handles this via `tests/conftest.py`. Do not run pytest from inside the `tests/` directory.

**`ModuleNotFoundError: No module named 'pytest'`**
```bash
pip install pytest
```

**Tests pass locally but fail in CI**
Ensure your CI installs all dependencies before running tests. No API keys or environment variables are needed — all external calls are mocked.

**`asyncio` warnings or errors in `test_alert_monitor.py`**
These tests create their own event loop to test the queue/enqueue logic. If you see `RuntimeWarning: coroutine was never awaited`, make sure you are using Python 3.10+.
