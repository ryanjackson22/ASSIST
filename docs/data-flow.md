# ASSIST Data Flow Diagram

```mermaid
flowchart TD
    A["/var/ossec/logs/alerts/alerts.json\n(Wazuh Security Alerts)"] -->|"New lines detected\n(watchdog + 5s polling)"| B["wazuh_monitor.sh\n(Entry Point, runs as sudo)"]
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

## How It Works

1. **Monitor** — `wazuh_monitor.sh` launches a Python watchdog that tails Wazuh's `alerts.json` for new entries
2. **Enqueue** — Each parsed JSON alert is placed individually onto an `asyncio.Queue`
3. **Workers** — A configurable pool of async workers (default 2, set via `AGENT_WORKERS`) pull alerts from the queue
4. **Agentic Triage** — Each worker runs a Claude tool-use loop (`agent.py`). Claude drives the investigation:
   - Calls `extract_iocs` to find IPs, domains, and hashes in the alert
   - Calls `virustotal_lookup` and `whois_lookup` to enrich each IOC
   - Assesses whether the alert is malicious or benign
   - If malicious/suspicious: calls `create_jira_ticket` with summary, description, priority, recommended actions, and labels
   - If benign: logs the reason and moves on — no ticket created
5. **Concurrency** — Multiple alerts are processed in parallel by separate workers, with bounded concurrency to respect API rate limits
