import json
import os
from pathlib import Path
import signal
import tempfile
import time
import unittest
from unittest.mock import patch

from tools import verify_baseline


def never_finishes(index, pipes, corpus, directory, evidence):
    ready_r, ready_w, start_r, start_w = pipes
    os.close(ready_r)
    os.close(start_w)
    os.write(ready_w, b'1')
    os.close(ready_w)
    os.read(start_r, 1)
    os.close(start_r)
    while True:
        signal.pause()


class ControllerTests(unittest.TestCase):
    def test_deadline_kills_and_reaps_both_active_workers(self):
        with tempfile.TemporaryDirectory() as temporary:
            scratch = Path(temporary)
            logs = scratch / 'logs'
            logs.mkdir()
            with patch.object(verify_baseline, 'worker', never_finishes):
                with self.assertRaisesRegex(RuntimeError, 'worker deadline'):
                    verify_baseline.run_round(0, scratch, logs, [], time.monotonic() + 1)
            statuses = json.loads((logs / 'round-0' / 'status.json').read_bytes())
            self.assertEqual(sorted(row['worker'] for row in statuses), [0, 1])
            for row in statuses:
                self.assertEqual(row['exit_status'], -signal.SIGKILL)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(row['pid'], os.WNOHANG)
