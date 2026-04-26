import os
import json
import asyncio
import tempfile
import pytest
from alert_monitor import FileChangeHandler


@pytest.fixture
def queue_and_handler(tmp_path):
    """Create a FileChangeHandler with a temp file and asyncio queue."""
    filepath = tmp_path / "alerts.json"
    filepath.write_text("")  # create empty file

    loop = asyncio.new_event_loop()
    queue = asyncio.Queue()
    handler = FileChangeHandler(str(filepath), queue, loop)

    def _drain():
        """Run pending callbacks scheduled via call_soon_threadsafe."""
        loop.call_soon(loop.stop)
        loop.run_forever()

    yield handler, queue, filepath, _drain
    loop.close()


class TestEnqueueAlerts:
    def test_enqueue_valid_alerts(self, queue_and_handler):
        handler, queue, _, drain = queue_and_handler
        alerts = [
            json.dumps({"rule": {"level": 5}, "data": {"srcip": "1.2.3.4"}}),
            json.dumps({"rule": {"level": 3}, "data": {}}),
            json.dumps({"rule": {"level": 10}, "data": {"srcip": "5.6.7.8"}}),
        ]
        content = "\n".join(alerts)
        handler._enqueue_alerts(content)
        drain()
        assert queue.qsize() == 3

    def test_enqueue_skips_invalid_json(self, queue_and_handler):
        handler, queue, _, drain = queue_and_handler
        content = '{"valid": true}\nthis is not json\n{"also_valid": true}'
        handler._enqueue_alerts(content)
        drain()
        assert queue.qsize() == 2

    def test_enqueue_skips_empty_lines(self, queue_and_handler):
        handler, queue, _, drain = queue_and_handler
        content = '\n\n{"alert": 1}\n\n\n{"alert": 2}\n\n'
        handler._enqueue_alerts(content)
        drain()
        assert queue.qsize() == 2


class TestFileChangeDetection:
    def test_file_truncation_resets_position(self, queue_and_handler):
        handler, _, filepath, _ = queue_and_handler
        # Simulate that the handler previously read up to byte 500
        handler.last_position = 500
        # Write less content (simulating truncation/rotation)
        filepath.write_text('{"alert": 1}')
        handler.check_for_new_content()
        assert handler.last_position < 500

    def test_no_change_skips_processing(self, queue_and_handler):
        handler, queue, filepath, _ = queue_and_handler
        # Set position to current file size (empty file = 0)
        handler.last_position = os.path.getsize(str(filepath))
        handler.check_for_new_content()
        assert queue.qsize() == 0

    def test_new_content_is_enqueued(self, queue_and_handler):
        handler, queue, filepath, drain = queue_and_handler
        handler.last_position = 0
        filepath.write_text('{"rule": {"level": 5}}\n')
        handler.check_for_new_content()
        drain()
        assert queue.qsize() == 1


class TestPartialLineHandling:
    """Wazuh writes alerts in chunks; we may poll mid-write. The tailer must
    not advance past an incomplete line, otherwise the partial line gets
    parsed as garbage AND its remainder gets skipped on the next poll."""

    def test_partial_line_is_not_consumed(self, queue_and_handler):
        handler, queue, filepath, drain = queue_and_handler
        handler.last_position = 0
        # Two complete alerts, then a partial line (no trailing \n) — simulates
        # Wazuh having flushed two full alerts plus the start of a third.
        partial = '{"rule": {"level": 5}}\n{"rule": {"level": 7}}\n{"rule": {"lev'
        filepath.write_text(partial)
        handler.check_for_new_content()
        drain()
        # Only the two complete alerts should be enqueued.
        assert queue.qsize() == 2
        # And last_position should still point before the partial line.
        assert handler.last_position == len(
            '{"rule": {"level": 5}}\n{"rule": {"level": 7}}\n'.encode('utf-8')
        )

    def test_partial_line_completes_on_next_poll(self, queue_and_handler):
        handler, queue, filepath, drain = queue_and_handler
        handler.last_position = 0
        # First write: one complete alert + partial.
        filepath.write_text('{"rule": {"level": 5}}\n{"rule": {"lev')
        handler.check_for_new_content()
        drain()
        assert queue.qsize() == 1

        # Second write: partial line completes + another full alert.
        filepath.write_text(
            '{"rule": {"level": 5}}\n{"rule": {"level": 7}}\n{"rule": {"level": 9}}\n'
        )
        handler.check_for_new_content()
        drain()
        # Both newly-completed alerts should now be enqueued.
        assert queue.qsize() == 3

    def test_no_complete_line_yet_does_not_advance(self, queue_and_handler):
        handler, queue, filepath, drain = queue_and_handler
        handler.last_position = 0
        # Write a partial line with no newline at all.
        filepath.write_text('{"rule": {"lev')
        handler.check_for_new_content()
        drain()
        assert queue.qsize() == 0
        assert handler.last_position == 0
