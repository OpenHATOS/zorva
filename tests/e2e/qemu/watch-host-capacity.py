#!/usr/bin/env python3
"""Stop a diagnostic guest if the host exceeds resource limits."""

import importlib.util
import os
from pathlib import Path
import select
import signal
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("capacity", Path(__file__).with_name("check-host-capacity.py"))
capacity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capacity)


def watch(pid, path, marker, interval_ms=5000):
    """Monitor a guest by pidfd so a reused PID cannot target another process."""
    try:
        pidfd = os.pidfd_open(pid)
    except ProcessLookupError:
        return 0
    with os.fdopen(pidfd, "rb", closefd=True) as handle:
        poller = select.poll()
        poller.register(handle.fileno(), select.POLLIN)
        while not poller.poll(interval_ms):
            try:
                problems = capacity.check_capacity(*capacity.readings(path))
            except (OSError, ValueError, KeyError, IndexError) as error:
                problems = [f"cannot verify host resources: {error}"]
            if problems:
                for problem in problems:
                    print(f"Stopping diagnostic guest: {problem}", file=sys.stderr, flush=True)
                Path(marker).touch()
                try:
                    signal.pidfd_send_signal(handle.fileno(), signal.SIGTERM)
                except ProcessLookupError:
                    pass
                return 1
    return 0


def main():
    if len(sys.argv) != 4:
        print("Usage: watch-host-capacity.py PID WORK_DIRECTORY STOP_MARKER", file=sys.stderr)
        return 2
    try:
        return watch(int(sys.argv[1]), sys.argv[2], sys.argv[3])
    except (OSError, ValueError, AttributeError) as error:
        print(f"Cannot monitor diagnostic guest: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
