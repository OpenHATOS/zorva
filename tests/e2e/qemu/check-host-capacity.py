#!/usr/bin/env python3
"""Preflight for the single-guest Fedora diagnostic harness."""

import math
import os
from pathlib import Path
import sys

GIB = 1024**3
MIN_AVAILABLE_MEMORY = 4 * GIB
MIN_AVAILABLE_DISK = 8 * GIB
MIN_DISK_FRACTION = 0.03
MAX_MEMORY_SOME = 5.0
MAX_MEMORY_FULL = 2.0
MAX_IO_SOME = 20.0
MAX_IO_FULL = 15.0


def check_capacity(disk_total, disk_available, memory_available, some, full, io_some=0.0, io_full=0.0, min_memory=MIN_AVAILABLE_MEMORY):
    """Return reasons not to start a guest based on host resource readings."""
    problems = []
    if disk_total <= 0 or disk_available < MIN_AVAILABLE_DISK or disk_available / disk_total < MIN_DISK_FRACTION:
        problems.append("insufficient free disk space (need at least 8 GiB and 3% of the filesystem)")
    if memory_available < min_memory:
        problems.append(f"insufficient available memory (need at least {min_memory // GIB} GiB)")
    if not math.isfinite(some) or not math.isfinite(full) or some > MAX_MEMORY_SOME or full > MAX_MEMORY_FULL:
        problems.append("host memory pressure is too high (10-second averages)")
    if not math.isfinite(io_some) or not math.isfinite(io_full) or io_some > MAX_IO_SOME or io_full > MAX_IO_FULL:
        problems.append("host I/O pressure is too high (10-second averages)")
    return problems


def readings(path):
    """Read available disk, memory, and memory and I/O pressure from Linux."""
    disk = os.statvfs(path)
    fields = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines() if ":" in line)
    memory_available = int(fields["MemAvailable"].split()[0]) * 1024
    pressures = []
    for resource in ("memory", "io"):
        pressure = {}
        for line in Path(f"/proc/pressure/{resource}").read_text().splitlines():
            category, *values = line.split()
            fields = dict(value.split("=", 1) for value in values)
            pressure[category] = float(fields["avg10"])
        pressures.extend((pressure["some"], pressure["full"]))
    return disk.f_blocks * disk.f_frsize, disk.f_bavail * disk.f_frsize, memory_available, *pressures


def main():
    if len(sys.argv) not in (2, 3):
        print("Usage: check-host-capacity.py WORK_DIRECTORY [MIN_MEMORY_GIB]", file=sys.stderr)
        return 2
    try:
        minimum = int(sys.argv[2]) * GIB if len(sys.argv) == 3 else MIN_AVAILABLE_MEMORY
        if minimum < MIN_AVAILABLE_MEMORY:
            raise ValueError("minimum memory cannot be lower than 4 GiB")
        problems = check_capacity(*readings(sys.argv[1]), min_memory=minimum)
    except (OSError, ValueError, KeyError, IndexError) as error:
        print(f"Cannot verify host resources: {error}", file=sys.stderr)
        return 1
    if problems:
        for problem in problems:
            print(f"Cannot start diagnostic guest: {problem}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
