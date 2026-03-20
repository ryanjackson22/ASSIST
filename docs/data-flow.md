# ASSIST Data Flow Diagram

```mermaid
flowchart TD
    A["/var/ossec/logs/alerts/alerts.json\n(Wazuh Security Alerts)"] -->|"New lines detected\n(watchdog + 5s polling)"| B["wazuh_monitor.sh\n(Entry Point, runs as sudo)"]
    B --> C["alert_monitor.py\n(FileChangeHandler)"]
    C -->|"Parse JSON alerts"| D["IOC Extractor\n(ioc_extractor.py)"]
    D -->|"Regex extraction:\nIPs, Domains, SHA256, MD5\n+ private IP filtering"| E["Enrichment Pipeline\n(pipeline.py)"]

    E --> F["VirusTotal Enricher\n(optional, requires VT_API_KEY)"]
    E --> G["WhoIs Enricher\n(always enabled)"]

    F -->|"GET /api/v3/..."| F1[("VirusTotal API\nmalicious/suspicious\ncounts")]
    G -->|"IP lookup"| G1[("ARIN RDAP API\nnetwork, country, org")]
    G -->|"Domain lookup"| G2[("WhoIs DB\nregistrar, creation date")]

    F1 --> H["Enrichment Data\n{ioc: {vt_stats, whois_info}}"]
    G1 --> H
    G2 --> H

    H --> I["Claude AI Analysis\n(claude-sonnet-4-6)"]
    C -->|"Raw alert JSON"| I

    I -->|"Structured output:\nSUMMARY, SEVERITY,\nDESCRIPTION, AFFECTED_SYSTEMS,\nIOCS, RECOMMENDED_ACTIONS"| J["Jira Ticket Builder\n(jira_builder.py)"]

    J -->|"Parse sections\nMap severity → priority\nAuto-generate labels"| K["POST /rest/api/2/issue"]
    K --> L[("Jira Cloud\nSOC Project Ticket")]

    style A fill:#f9d,stroke:#333
    style L fill:#9df,stroke:#333
    style I fill:#fd9,stroke:#333
    style F1 fill:#ddd,stroke:#666
    style G1 fill:#ddd,stroke:#666
    style G2 fill:#ddd,stroke:#666
```

## How It Works

1. **Monitor** — `wazuh_monitor.sh` launches a Python watchdog that tails Wazuh's `alerts.json` for new entries
2. **Extract** — Each alert is parsed and scanned for IOCs (IPs, domains, file hashes) via regex, filtering out private IPs
3. **Enrich** — IOCs are sent through an enrichment pipeline: VirusTotal (malware detection stats) and WhoIs/RDAP (ownership info)
4. **Analyze** — The raw alert + enrichment data go to Claude (`claude-sonnet-4-6`), which returns a structured triage: summary, severity, affected systems, and recommended actions
5. **Ticket** — `JiraTicketBuilder` parses Claude's output, maps severity to Jira priority, auto-tags with labels (`wazuh-alert`, `ioc-ip`, `confirmed-malicious`, etc.), and POSTs the ticket to Jira Cloud
