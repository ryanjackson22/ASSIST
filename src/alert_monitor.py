import sys
import time
import os
import json
import asyncio
import traceback
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from agent import run_agent_loop
from config import config
from exceptions import AlertIngestionError


class FileChangeHandler(FileSystemEventHandler):
    """Watches a file for appended content and enqueues each alert."""

    def __init__(self, filepath: str, queue: asyncio.Queue, loop: asyncio.AbstractEventLoop):
        self.filepath = os.path.abspath(filepath)
        self.last_position = 0
        self.last_check = time.time()
        self._queue = queue
        self._loop = loop

        if os.path.exists(self.filepath):
            self.last_position = os.path.getsize(self.filepath)
            print(f"Monitoring {self.filepath} from position {self.last_position}")

    def on_modified(self, event):
        event_path = os.path.abspath(event.src_path)
        if event_path != self.filepath:
            return

        current_time = time.time()
        if current_time - self.last_check < config.monitor_debounce:
            return
        self.last_check = current_time

        try:
            self.check_for_new_content()
        except AlertIngestionError as e:
            print(f"[monitor] {e}")
            traceback.print_exc()

    def check_for_new_content(self):
        try:
            current_size = os.path.getsize(self.filepath)

            if current_size < self.last_position:
                print("File was truncated/rotated — resetting position")
                self.last_position = 0

            if current_size == self.last_position:
                return

            with open(self.filepath, 'r', encoding='utf-8', errors='ignore') as f:
                f.seek(self.last_position)
                new_content = f.read()
                self.last_position = f.tell()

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


async def worker(queue: asyncio.Queue, worker_id: int):
    """Pull alerts from the queue and run agentic triage."""
    print(f"[worker-{worker_id}] Ready")
    while True:
        alert = await queue.get()
        try:
            await run_agent_loop(alert, worker_id)
        except Exception as e:
            print(f"[worker-{worker_id}] Error processing alert: {e}")
            traceback.print_exc()
        finally:
            queue.task_done()


async def async_main(filepath: str):
    """Start the async queue, workers, and file monitor."""
    num_workers = config.agent_workers
    queue: asyncio.Queue = asyncio.Queue()
    loop = asyncio.get_running_loop()

    # Start workers
    workers = []
    for i in range(num_workers):
        task = asyncio.create_task(worker(queue, i))
        workers.append(task)

    # Start watchdog observer in a thread
    handler = FileChangeHandler(filepath, queue, loop)
    observer = Observer()
    watch_dir = os.path.dirname(filepath)
    observer.schedule(handler, path=watch_dir, recursive=False)
    observer.start()

    print(f"\nMonitoring: {filepath}")
    print(f"Workers: {num_workers}")
    print("Press Ctrl+C to stop\n")

    # Polling fallback — check every 5 seconds
    try:
        while True:
            await asyncio.sleep(config.monitor_poll_interval)
            try:
                await asyncio.to_thread(handler.check_for_new_content)
            except AlertIngestionError as e:
                print(f"[monitor] {e}")
    except asyncio.CancelledError:
        pass
    finally:
        observer.stop()
        observer.join()
        for w in workers:
            w.cancel()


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
        print("\nStopping monitor...")
    print("Monitor stopped.")


if __name__ == "__main__":
    main()
