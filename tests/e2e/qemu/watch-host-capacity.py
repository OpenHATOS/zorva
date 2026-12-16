#!/usr/bin/env python3
"""Stop a diagnostic guest if the host exceeds resource limits."""

import importlib.util
from contextlib import ExitStack
import os
from pathlib import Path
import select
import signal
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("capacity", Path(__file__).with_name("check-host-capacity.py"))
capacity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capacity)


def stop_guest(pidfd, marker):
    """Stop the identified guest even if its work directory disappeared."""
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        Path(marker).touch()
    except OSError as error:
        print(f"Cannot record guest stop: {error}", file=sys.stderr, flush=True)
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if not poller.poll(5000):
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass


def watch(pid, path, marker, interval_ms=5000, owner_pid=None):
    """Monitor a guest by pidfd so a reused PID cannot target another process."""
    try:
        pidfd = os.pidfd_open(pid)
    except ProcessLookupError:
        return 0
    with ExitStack() as stack:
        handle = stack.enter_context(os.fdopen(pidfd, "rb", closefd=True))
        poller = select.poll()
        poller.register(handle.fileno(), select.POLLIN)
        owner = None
        if owner_pid is not None:
            try:
                owner = stack.enter_context(os.fdopen(os.pidfd_open(owner_pid), "rb", closefd=True))
                poller.register(owner.fileno(), select.POLLIN)
            except ProcessLookupError:
                stop_guest(handle.fileno(), marker)
                return 1
        while True:
            ready = poller.poll(interval_ms)
            if any(fd == handle.fileno() for fd, _ in ready):
                return 0
            if owner is not None and any(fd == owner.fileno() for fd, _ in ready):
                print("Stopping diagnostic guest: harness exited", file=sys.stderr, flush=True)
                stop_guest(handle.fileno(), marker)
                return 1
            try:
                problems = (["another guest requested a resource stop"] if Path(marker).exists()
                            else capacity.check_capacity(*capacity.readings(path)))
            except (OSError, ValueError, KeyError, IndexError) as error:
                problems = [f"cannot verify host resources: {error}"]
            if problems:
                for problem in problems:
                    print(f"Stopping diagnostic guest: {problem}", file=sys.stderr, flush=True)
                stop_guest(handle.fileno(), marker)
                return 1
    return 0


def main():
    if len(sys.argv) not in (4, 5):
        print("Usage: watch-host-capacity.py PID WORK_DIRECTORY STOP_MARKER [OWNER_PID]", file=sys.stderr)
        return 2
    try:
        owner_pid = int(sys.argv[4]) if len(sys.argv) == 5 else None
        return watch(int(sys.argv[1]), sys.argv[2], sys.argv[3], owner_pid=owner_pid)
    except (OSError, ValueError, AttributeError) as error:
        print(f"Cannot monitor diagnostic guest: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
