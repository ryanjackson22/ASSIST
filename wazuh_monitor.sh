#!/bin/bash
source keys.env

# wazuh_monitor.sh - Monitor Wazuh alerts and summarize with Claude

# Configuration
WAZUH_LOG="/var/ossec/logs/alerts/alerts.json"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_SCRIPT="$SCRIPT_DIR/alert_monitor.py"
VENV_DIR="$SCRIPT_DIR/venv"

export ANTHROPIC_API_KEY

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

# Check if ANTHROPIC_API_KEY is set
#if [ -z "$ANTHROPIC_API_KEY" ]; then
#    echo -e "${RED}Error: ANTHROPIC_API_KEY environment variable not set${NC}"
#    echo "Please set it with: export ANTHROPIC_API_KEY='your-api-key'"
#    exit 1
#fi

# Check if Python script exists
if [ ! -f "$PYTHON_SCRIPT" ]; then
    echo -e "${RED}Error: Python script not found at $PYTHON_SCRIPT${NC}"
    exit 1
fi

# Set up virtual environment if it doesn't exist
if [ ! -d "$VENV_DIR" ]; then
    echo -e "${YELLOW}Setting up Python virtual environment...${NC}"
    python3 -m venv "$VENV_DIR"
    source "$VENV_DIR/bin/activate"
    pip install --upgrade pip
    pip install watchdog anthropic
else
    source "$VENV_DIR/bin/activate"
fi

# Verify dependencies are installed
echo -e "${GREEN}Checking dependencies...${NC}"
python3 -c "import watchdog, anthropic" 2>/dev/null
if [ $? -ne 0 ]; then
    echo -e "${YELLOW}Installing missing dependencies...${NC}"
    pip install watchdog anthropic
fi

echo -e "${GREEN}Starting Wazuh log monitor...${NC}"
echo -e "Monitoring: ${YELLOW}$WAZUH_LOG${NC}"
echo -e "Press Ctrl+C to stop\n"

# Run the monitor
python3 "$PYTHON_SCRIPT" "$WAZUH_LOG"
