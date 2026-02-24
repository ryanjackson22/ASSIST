#!/bin/bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
source "$PROJECT_ROOT/keys.env"

# wazuh_monitor.sh - Monitor Wazuh alerts and summarize with Claude

# Configuration
WAZUH_LOG="/var/ossec/logs/alerts/alerts.json"
PYTHON_SCRIPT="$PROJECT_ROOT/src/alert_monitor.py"
VENV_DIR="$PROJECT_ROOT/venv"

export ANTHROPIC_API_KEY
export VT_API_KEY        # optional: VirusTotal enrichment (https://www.virustotal.com)
export JIRA_URL          # optional: e.g. https://yourorg.atlassian.net
export JIRA_PROJECT      # optional: e.g. SOC
export JIRA_EMAIL        # optional: Jira account email
export JIRA_API_TOKEN    # optional: Jira API token

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if running as root (needed for Wazuh logs)
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Error: This script must be run as root to access Wazuh logs${NC}"
    echo "Please run: sudo $0"
    exit 1
fi

# Check if Wazuh log file exists
if [ ! -f "$WAZUH_LOG" ]; then
    echo -e "${RED}Error: Wazuh alerts file not found at $WAZUH_LOG${NC}"
    echo "Please verify Wazuh is installed and the path is correct"
    exit 1
fi

# Check if Python script exists
if [ ! -f "$PYTHON_SCRIPT" ]; then
    echo -e "${RED}Error: Python script not found at $PYTHON_SCRIPT${NC}"
    exit 1
fi

# Set up virtual environment if missing or broken
if ! "$VENV_DIR/bin/pip" --version &>/dev/null; then
    echo -e "${YELLOW}Setting up Python virtual environment...${NC}"
    rm -rf "$VENV_DIR"
    python3 -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/pip" install --upgrade pip --quiet
"$VENV_DIR/bin/pip" install watchdog anthropic requests python-whois --quiet

echo -e "${GREEN}Starting Wazuh log monitor...${NC}"
echo -e "Monitoring: ${YELLOW}$WAZUH_LOG${NC}"
echo -e "Press Ctrl+C to stop\n"

# Run the monitor
"$VENV_DIR/bin/python3" "$PYTHON_SCRIPT" "$WAZUH_LOG"
