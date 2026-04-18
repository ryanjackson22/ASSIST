#!/usr/bin/env python3
"""Run a single alert through the agentic triage loop for testing.

This harness makes real calls to the Anthropic API (and, if configured,
VirusTotal and Jira) — each run consumes API tokens and may create a live
Jira ticket. Use it for local smoke tests, not in CI. The mocked unit
tests in tests/ are the right place for automated coverage.

Usage:
    source .env
    python scripts/test_run.py                    # use built-in sample alert
    python scripts/test_run.py path/to/alert.json # use custom alert file
"""
import sys
import os
import json
import asyncio

# Add src/ to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from agent import run_agent_loop

SAMPLE_ALERT = {
    "timestamp": "2026-03-26T17:01:00+00:00",
    "rule": {
        "level": 12,
        "description": "Outbound connection to known malicious IP detected",
        "id": "100200",
        "groups": ["network", "threat_intel"],
    },
    "agent": {
        "id": "001",
        "name": "web-server-01",
        "ip": "10.0.1.5",
    },
    "data": {
        "srcip": "45.33.32.156",
        "dstip": "8.8.4.4",
        "dstport": "443",
    },
    "full_log": (
        "Mar 26 17:01:00 web-server-01 suricata[9821]: "
        "ET MALWARE Known C2 Channel - outbound connection from 10.0.1.5:48291 - SHA256: "
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ),
}


def main():
    if not os.getenv("ANTHROPIC_API_KEY"):
        print("Error: ANTHROPIC_API_KEY not set. Run: source .env")
        sys.exit(1)

    # Load alert from file or use built-in sample
    if len(sys.argv) > 1:
        path = sys.argv[1]
        print(f"Loading alert from: {path}")
        with open(path) as f:
            alert = json.load(f)
    else:
        print("Using built-in sample alert (malicious C2 connection)")
        alert = SAMPLE_ALERT

    print(f"\nAlert: {alert['rule']['description']}")
    print(f"Level: {alert['rule']['level']}")
    print(f"Agent: {alert['agent']['name']}")
    print(f"\n{'='*60}")
    print("Starting agentic triage...")
    print(f"{'='*60}\n")

    asyncio.run(run_agent_loop(alert, worker_id=0))

    print(f"\n{'='*60}")
    print("Done.")


if __name__ == "__main__":
    main()
