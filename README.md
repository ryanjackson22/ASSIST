# ASSIST

Automated Security System for Incident Smart Triage – **Project Assist**

## Testing

### Prerequisites

Install project dependencies and pytest:

```bash
pip install anthropic watchdog requests python-whois pytest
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

**`ModuleNotFoundError: No module named 'anthropic'` (or `whois`, `watchdog`)**
Project dependencies aren't installed. Run:
```bash
pip install anthropic watchdog requests python-whois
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
