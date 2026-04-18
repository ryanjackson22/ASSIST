# Alert Monitor

## Overview

The alert monitor (`src/alert_monitor.py`) is the entry point for ASSIST's real-time alert processing. It tails a file (typically a Wazuh alerts log) for new content, parses each appended JSON line into an alert object, and dispatches alerts to a pool of async workers that run the agentic triage loop.

## How It Works

The monitor polls the target file on a fixed interval (default 1 second, set via `MONITOR_POLL_INTERVAL`). On each tick:

1. The file size is compared against the last known read position.
2. If new bytes are present, the file is read from the last position forward.
3. Each line is parsed as a JSON object (JSON Lines format).
4. Valid alerts are enqueued into an `asyncio.Queue`.
5. Async worker tasks pull alerts from the queue and run `run_agent_loop()` for each one.

The monitor handles file truncation and rotation by resetting its read position to the beginning of the file whenever the current size drops below the last position.

Polling is used in place of filesystem event notifications (e.g. `inotify` / `watchdog`) because event-based watching is unreliable on Docker bind mounts, NFS, and SMB — all likely deployment targets for a SOC tool. A 1-second poll yields comparable detection latency for alert triage while working identically on every filesystem.

## Key Classes and Functions

### `FileChangeHandler`

A plain class (no watchdog base) responsible for tracking file position and parsing new alerts.

| Method | Description |
|---|---|
| `__init__(filepath, queue, loop)` | Initializes the handler, sets the read position to the current end of the file, and stores references to the async queue and event loop. |
| `check_for_new_content()` | Reads new bytes from the file starting at `last_position`. Handles truncation/rotation. Delegates parsing to `_enqueue_alerts()`. |
| `_enqueue_alerts(new_content)` | Splits content into lines, parses each as JSON, and enqueues valid alerts via `loop.call_soon_threadsafe()`. Logs parse errors and skips malformed lines. |

### `worker(queue, worker_id)`

An async task that continuously pulls alerts from the queue and runs `run_agent_loop()`. Errors are caught and logged without crashing the worker.

### `async_main(filepath)`

Sets up the full processing pipeline:
- Creates the async queue.
- Spawns worker tasks (number controlled by `AGENT_WORKERS` env var, default 2).
- Runs the polling loop, calling `handler.check_for_new_content()` every `MONITOR_POLL_INTERVAL` seconds via `asyncio.to_thread` so blocking I/O doesn't stall the event loop.
- Handles graceful shutdown on cancellation.

### `main()`

CLI entry point. Reads the file path from `sys.argv[1]`, prints startup diagnostics, and calls `asyncio.run(async_main(...))`. Handles `KeyboardInterrupt` for clean shutdown.

## Inputs and Outputs

### Input

The monitored file must contain one JSON object per line (JSON Lines format). Each line represents a Wazuh alert:

```json
{"rule": {"level": 10, "description": "..."}, "data": {"srcip": "1.2.3.4"}, "full_log": "..."}
```

### Output

The monitor itself produces no data output. It feeds alerts into the agent pipeline, which handles triage and Jira ticket creation. Processing status is printed to stdout.

## Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `AGENT_WORKERS` | No | `2` | Number of concurrent async worker tasks. |
| `MONITOR_POLL_INTERVAL` | No | `1` | Seconds between file polls. Lower = faster detection, higher = less idle work. |
| `ANTHROPIC_API_KEY` | Yes | -- | Required by the agent loop (passed through). |
| `VT_API_KEY` | No | -- | Required for VirusTotal enrichment (passed through). |

### CLI Usage

```
python alert_monitor.py <path-to-alerts-file>
```

The file does not need to exist at startup; the monitor will begin watching once it appears. If it does exist, the monitor starts reading from the end of the file (only new content is processed).

## Dependencies

- `asyncio` -- Async queue and worker management.
- Internal modules: `agent.run_agent_loop`, `exceptions.AlertIngestionError`.

## Usage Example

```bash
# Start the monitor with default 2 workers
python src/alert_monitor.py /var/ossec/logs/alerts/alerts.json

# Start with 4 workers and a 2-second poll
AGENT_WORKERS=4 MONITOR_POLL_INTERVAL=2 python src/alert_monitor.py /var/ossec/logs/alerts/alerts.json
```

To test locally, you can append a JSON alert to the watched file:

```bash
echo '{"rule":{"level":10,"description":"Test alert"},"data":{"srcip":"45.33.32.156"},"full_log":"test"}' >> /tmp/test_alerts.json
```
