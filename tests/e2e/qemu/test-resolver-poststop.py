#!/usr/bin/env python3
"""Check the packaged resolver post-stop hook without touching the host resolver."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
UNIT = ROOT / "client/deploy/systemd/zorvad.service"


class ResolverPostStopTests(unittest.TestCase):
    def test_hook_retries_pending_cleanup_and_preserves_unrelated_config(self):
        line = next(line for line in UNIT.read_text().splitlines() if line.startswith("ExecStopPost="))
        command = shlex.split(line.removeprefix("ExecStopPost=").removeprefix("-"))
        self.assertEqual(command[:2], ["/bin/sh", "-c"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dropin = root / "zorva.conf"
            marker = root / "pending"
            unrelated = root / "other.conf"
            calls = root / "calls"
            unrelated.write_text("preserve")
            systemctl = root / "systemctl"
            systemctl.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_CALLS"\n')
            systemctl.chmod(0o755)
            script = command[2].replace("/run/systemd/resolved.conf.d/80-zorva.conf", str(dropin)).replace("/run/zorva/resolved-cleanup-pending", str(marker))
            env = os.environ | {"PATH": f"{root}:{os.environ['PATH']}", "TEST_CALLS": str(calls)}
            subprocess.run(["/bin/sh", "-c", script], env=env, check=True)
            self.assertFalse(calls.exists())
            marker.touch()
            subprocess.run(["/bin/sh", "-c", script], env=env, check=True)
            self.assertEqual(calls.read_text().splitlines(), ["--no-block try-restart systemd-resolved.service"])
            marker.unlink()
            dropin.write_text("managed")
            subprocess.run(["/bin/sh", "-c", script], env=env, check=True)
            self.assertFalse(dropin.exists())
            self.assertEqual(len(calls.read_text().splitlines()), 2)
            self.assertEqual(unrelated.read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
