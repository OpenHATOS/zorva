#!/usr/bin/env python3
"""Exercise the diagnostic guest watchdog with disposable child processes."""

import importlib.util
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("watchdog", Path(__file__).with_name("watch-host-capacity.py"))
watchdog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watchdog)


class WatchdogTests(unittest.TestCase):
    def test_pressure_stops_child_and_records_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "stopped"
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                with patch.object(watchdog.capacity, "readings", return_value=(100 * watchdog.capacity.GIB, 20 * watchdog.capacity.GIB, 8 * watchdog.capacity.GIB, 9.0, 0.0)):
                    self.assertEqual(watchdog.watch(child.pid, directory, marker, interval_ms=10), 1)
                self.assertEqual(child.wait(timeout=3), -signal.SIGTERM)
                self.assertTrue(marker.exists())
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def test_healthy_child_can_finish(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "stopped"
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.05)"])
            try:
                with patch.object(watchdog.capacity, "readings", return_value=(100 * watchdog.capacity.GIB, 20 * watchdog.capacity.GIB, 8 * watchdog.capacity.GIB, 0.1, 0.1)):
                    self.assertEqual(watchdog.watch(child.pid, directory, marker, interval_ms=10), 0)
                self.assertEqual(child.wait(timeout=3), 0)
                self.assertFalse(marker.exists())
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def test_io_pressure_stops_child(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "stopped"
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                with patch.object(watchdog.capacity, "readings", return_value=(100 * watchdog.capacity.GIB, 20 * watchdog.capacity.GIB, 8 * watchdog.capacity.GIB, 0, 0, 0, 16)):
                    self.assertEqual(watchdog.watch(child.pid, directory, marker, interval_ms=10), 1)
                self.assertEqual(child.wait(timeout=3), -signal.SIGTERM)
                self.assertTrue(marker.exists())
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def test_shared_stop_marker_stops_the_other_guest(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "stopped"
            marker.touch()
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                with patch.object(watchdog.capacity, "readings", return_value=(100 * watchdog.capacity.GIB, 20 * watchdog.capacity.GIB, 8 * watchdog.capacity.GIB, 0.1, 0.1)):
                    self.assertEqual(watchdog.watch(child.pid, directory, marker, interval_ms=10), 1)
                self.assertEqual(child.wait(timeout=3), -signal.SIGTERM)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def test_harness_exit_stops_guest(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "stopped"
            owner = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.05)"])
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                with patch.object(watchdog.capacity, "readings", return_value=(100 * watchdog.capacity.GIB, 20 * watchdog.capacity.GIB, 8 * watchdog.capacity.GIB, 0.1, 0.1)):
                    self.assertEqual(watchdog.watch(child.pid, directory, marker, interval_ms=10, owner_pid=owner.pid), 1)
                self.assertEqual(child.wait(timeout=3), -signal.SIGTERM)
                self.assertTrue(marker.exists())
            finally:
                for process in (owner, child):
                    if process.poll() is None:
                        process.kill()
                    process.wait()

    def test_already_exited_child_is_not_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            child = subprocess.Popen([sys.executable, "-c", "pass"])
            child.wait(timeout=3)
            self.assertEqual(watchdog.watch(child.pid, directory, Path(directory) / "stopped", interval_ms=10), 0)


if __name__ == "__main__":
    unittest.main()
