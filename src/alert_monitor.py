import sys
import time
import os
import json
import signal
import asyncio
import traceback

from agent import run_agent_loop
from config import config
from exceptions import AlertIngestionError


class FileChangeHandler:
    """Tails a file for appended content and enqueues each alert."""

    def __init__(self, filepath: str, queue: asyncio.Queue, loop: asyncio.AbstractEventLoop):
        self.filepath = os.path.abspath(filepath)
        self.last_position = 0
        self._queue = queue
        self._loop = loop

        if os.path.exists(self.filepath):
            self.last_position = os.path.getsize(self.filepath)
            print(f"Monitoring {self.filepath} from position {self.last_position}")

    def check_for_new_content(self):
        try:
            current_size = os.path.getsize(self.filepath)

            if current_size < self.last_position:
                print("File was truncated/rotated — resetting position")
                self.last_position = 0

            if current_size == self.last_position:
                return

            # Read in binary so byte offsets are unambiguous — Wazuh writes
            # in chunks and we can land mid-line. We commit our position only
            # up to the last newline; any trailing partial line is left for
            # the next poll, when Wazuh will have finished flushing it.
            with open(self.filepath, 'rb') as f:
                f.seek(self.last_position)
                raw = f.read(current_size - self.last_position)

            last_nl = raw.rfind(b'\n')
            if last_nl == -1:
                # No complete line yet — wait for more bytes.
                return

            complete_bytes = raw[:last_nl + 1]
            self.last_position += len(complete_bytes)

            new_content = complete_bytes.decode('utf-8', errors='ignore')
            if new_content.strip():
                self._enqueue_alerts(new_content)

        except AlertIngestionError:
            raise
        except Exception as e:
            raise AlertIngestionError(self.filepath, e) from e

    def _enqueue_alerts(self, new_content: str):
        """Parse JSON lines and enqueue each alert individually."""
        count = 0
        for line in new_content.strip().split('\n'):
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
                self._loop.call_soon_threadsafe(self._queue.put_nowait, alert)
                count += 1
            except json.JSONDecodeError as e:
                print(f"JSON decode error (skipping line): {e}")

        if count:
            print(f"[{time.strftime('%H:%M:%S')}] Enqueued {count} alert(s) — "
                  f"queue depth: {self._queue.qsize()}")


async def worker(queue: asyncio.Queue, worker_id: int, shutdown_event: asyncio.Event):
    """Pull alerts from the queue and run agentic triage.

    On shutdown: stops pulling new alerts but finishes the one currently in hand.
    """
    print(f"[worker-{worker_id}] Ready")
    while not shutdown_event.is_set():
        get_task = asyncio.create_task(queue.get())
        stop_task = asyncio.create_task(shutdown_event.wait())
        done, _ = await asyncio.wait(
            {get_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if get_task not in done:
            get_task.cancel()
            break
        stop_task.cancel()

        alert = get_task.result()
        try:
            await run_agent_loop(alert, worker_id)
        except Exception as e:
            print(f"[worker-{worker_id}] Error processing alert: {e}")
            traceback.print_exc()
        finally:
            queue.task_done()
    print(f"[worker-{worker_id}] Stopped")


async def async_main(filepath: str):
    """Start the async queue, workers, and file monitor."""
    num_workers = config.agent_workers
    queue: asyncio.Queue = asyncio.Queue()
    loop = asyncio.get_running_loop()
    shutdown_event = asyncio.Event()

    workers = [
        asyncio.create_task(worker(queue, i, shutdown_event))
        for i in range(num_workers)
    ]

    def request_shutdown(signame: str):
        if shutdown_event.is_set():
            print(f"\n[monitor] Second {signame} received — cancelling in-flight workers")
            for w in workers:
                if not w.done():
                    w.cancel()
            return
        print(f"\n[monitor] Received {signame}, draining (press again to force exit)...")
        shutdown_event.set()

    for signame in ("SIGINT", "SIGTERM"):
        try:
            loop.add_signal_handler(getattr(signal, signame), request_shutdown, signame)
        except NotImplementedError:
            pass  # Windows / unsupported platforms — fall back to KeyboardInterrupt

    handler = FileChangeHandler(filepath, queue, loop)

    print(f"\nMonitoring: {filepath}")
    print(f"Workers: {num_workers}")
    print(f"Poll interval: {config.monitor_poll_interval}s")
    print(f"Drain timeout: {config.drain_timeout}s")
    print("Press Ctrl+C to stop\n")

    try:
        while not shutdown_event.is_set():
            try:
                await asyncio.wait_for(
                    shutdown_event.wait(), timeout=config.monitor_poll_interval
                )
                break
            except asyncio.TimeoutError:
                pass
            try:
                await asyncio.to_thread(handler.check_for_new_content)
            except AlertIngestionError as e:
                print(f"[monitor] {e}")
    finally:
        print("[monitor] Waiting for workers to finish current alerts...")
        try:
            await asyncio.wait_for(
                asyncio.gather(*workers, return_exceptions=True),
                timeout=config.drain_timeout,
            )
            print("[monitor] All workers finished cleanly")
        except asyncio.TimeoutError:
            still_running = sum(1 for w in workers if not w.done())
            print(
                f"[monitor] Drain timeout ({config.drain_timeout}s) reached — "
                f"forcing exit with {still_running} worker(s) still in-flight"
            )
            for w in workers:
                if not w.done():
                    w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)


def main():
    if len(sys.argv) < 2:
        print("Usage: python alert_monitor.py <path-to-file>")
        sys.exit(1)

    filepath = os.path.abspath(sys.argv[1])

    print(f"Starting ASSIST agentic monitor")
    print(f"File: {filepath}")
    print(f"File exists: {os.path.exists(filepath)}")
    print(f"File size: {os.path.getsize(filepath) if os.path.exists(filepath) else 'N/A'}")

    try:
        asyncio.run(async_main(filepath))
    except KeyboardInterrupt:
        # Fallback for platforms where add_signal_handler isn't available.
        print("\nStopping monitor...")
    print("Monitor stopped.")


if __name__ == "__main__":
    main()
