import sys
import time
import os
import json
import traceback
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from anthropic import Anthropic

MODEL = "claude-sonnet-4-6"
MAX_TOKENS = 1024


class FileChangeHandler(FileSystemEventHandler):
    def __init__(self, filepath):
        self.filepath = os.path.abspath(filepath)
        self.last_position = 0
        self.last_check = time.time()

        api_key = os.getenv('ANTHROPIC_API_KEY')
        if not api_key:
            raise ValueError("Please set ANTHROPIC_API_KEY environment variable")
        self.client = Anthropic(api_key=api_key)

        if os.path.exists(self.filepath):
            self.last_position = os.path.getsize(self.filepath)
            print(f"Monitoring {self.filepath} from position {self.last_position}")

    def on_modified(self, event):
        event_path = os.path.abspath(event.src_path)

        if event_path != self.filepath:
            return

        current_time = time.time()
        if current_time - self.last_check < 0.1:
            return
        self.last_check = current_time

        self.check_for_new_content()

    def check_for_new_content(self):
        try:
            current_size = os.path.getsize(self.filepath)

            print(f"[{time.strftime('%H:%M:%S')}] File check - Last: {self.last_position}, Current: {current_size}")

            if current_size < self.last_position:
                print("File was truncated/rotated - resetting position")
                self.last_position = 0

            if current_size == self.last_position:
                return

            with open(self.filepath, 'r', encoding='utf-8', errors='ignore') as f:
                f.seek(self.last_position)
                new_content = f.read()
                self.last_position = f.tell()

            if new_content.strip():
                print(f"\n{'='*60}")
                print(f"NEW CONTENT ({len(new_content)} bytes):")
                print(f"{'='*60}")
                print(new_content[:500])
                if len(new_content) > 500:
                    print(f"... (truncated, total {len(new_content)} bytes)")
                print(f"{'='*60}\n")

                self.process_alerts(new_content)

        except Exception as e:
            print(f"Error in check_for_new_content: {e}")
            traceback.print_exc()

    def process_alerts(self, new_content):
        try:
            lines = new_content.strip().split('\n')
            alerts = []

            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    alert = json.loads(line)
                    alerts.append(alert)
                except json.JSONDecodeError as e:
                    print(f"JSON decode error: {e}")
                    continue

            if alerts:
                print(f"Parsed {len(alerts)} alert(s)")
                self.summarize_alerts(alerts)
            else:
                print("No valid JSON alerts found, using raw text")
                self.summarize_changes(new_content)

        except Exception as e:
            print(f"Error processing alerts: {e}")
            traceback.print_exc()

    def _call_claude(self, prompt, max_tokens=MAX_TOKENS):
        message = self.client.messages.create(
            model=MODEL,
            max_tokens=max_tokens,
            messages=[{"role": "user", "content": prompt}]
        )
        return message.content[0].text

    def summarize_alerts(self, alerts):
        try:
            print("\n" + "="*60)
            print("SENDING TO CLAUDE...")
            print("="*60)

            alert_summary = f"Number of new alerts: {len(alerts)}\n\n"
            for i, alert in enumerate(alerts, 1):
                alert_summary += f"Alert {i}:\n"
                alert_summary += f"  Rule: {alert.get('rule', {}).get('description', 'N/A')}\n"
                alert_summary += f"  Level: {alert.get('rule', {}).get('level', 'N/A')}\n"
                alert_summary += f"  Agent: {alert.get('agent', {}).get('name', 'N/A')}\n"
                alert_summary += f"  Time: {alert.get('timestamp', 'N/A')}\n"
                alert_summary += "\n"

            summary = self._call_claude(
                f"Analyze these Wazuh security alerts and provide a concise summary:\n\n{alert_summary}"
            )
            print(f"\n📝 CLAUDE'S ANALYSIS:")
            print("="*60)
            print(summary)
            print("="*60 + "\n")

        except Exception as e:
            print(f"Error getting summary from Claude: {e}")
            traceback.print_exc()

    def summarize_changes(self, new_content):
        try:
            print("Requesting summary from Claude...")
            summary = self._call_claude(
                f"Summarize the following new content from a Wazuh alerts file:\n\n{new_content[:2000]}",
                max_tokens=512
            )
            print(f"\n📝 Summary:\n{summary}\n")
            print("-" * 50)

        except Exception as e:
            print(f"Error getting summary from Claude: {e}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python alert_monitor.py <path-to-file>")
        sys.exit(1)

    filepath = os.path.abspath(sys.argv[1])

    print(f"Starting file monitor for: {filepath}")
    print(f"File exists: {os.path.exists(filepath)}")
    print(f"File size: {os.path.getsize(filepath) if os.path.exists(filepath) else 'N/A'}")

    event_handler = FileChangeHandler(filepath)
    observer = Observer()

    watch_dir = os.path.dirname(filepath)
    print(f"Watching directory: {watch_dir}")
    observer.schedule(event_handler, path=watch_dir, recursive=False)
    observer.start()

    print("Starting polling backup (checks every 5 seconds)...\n")

    try:
        while True:
            time.sleep(5)
            event_handler.check_for_new_content()
    except KeyboardInterrupt:
        print("\nStopping monitor...")
        observer.stop()
    observer.join()
    print("Monitor stopped.")


if __name__ == "__main__":
    main()
