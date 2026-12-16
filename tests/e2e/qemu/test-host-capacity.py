#!/usr/bin/env python3
"""Exercise resource limits without launching a guest."""

import importlib.util
from pathlib import Path
import unittest
import sys

sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("capacity", Path(__file__).with_name("check-host-capacity.py"))
capacity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capacity)


class CapacityTests(unittest.TestCase):
    def test_healthy_host_can_run(self):
        self.assertEqual(capacity.check_capacity(100 * capacity.GIB, 20 * capacity.GIB, 8 * capacity.GIB, 0.5, 0.1), [])

    def test_low_absolute_and_fractional_disk_are_rejected(self):
        self.assertTrue(capacity.check_capacity(100 * capacity.GIB, 7 * capacity.GIB, 8 * capacity.GIB, 0, 0))
        self.assertTrue(capacity.check_capacity(1000 * capacity.GIB, 29 * capacity.GIB, 8 * capacity.GIB, 0, 0))

    def test_low_memory_and_pressure_are_rejected(self):
        self.assertTrue(capacity.check_capacity(100 * capacity.GIB, 20 * capacity.GIB, 3 * capacity.GIB, 0, 0))
        self.assertTrue(capacity.check_capacity(100 * capacity.GIB, 20 * capacity.GIB, 8 * capacity.GIB, 5.1, 0))
        self.assertTrue(capacity.check_capacity(100 * capacity.GIB, 20 * capacity.GIB, 8 * capacity.GIB, 0, 2.1))
        self.assertTrue(capacity.check_capacity(100 * capacity.GIB, 20 * capacity.GIB, 8 * capacity.GIB, float("nan"), 0))

    def test_two_guest_minimum_is_stricter(self):
        args = (100 * capacity.GIB, 20 * capacity.GIB, 7 * capacity.GIB, 0, 0)
        self.assertEqual(capacity.check_capacity(*args), [])
        self.assertTrue(capacity.check_capacity(*args, min_memory=8 * capacity.GIB))

    def test_high_or_invalid_io_pressure_is_rejected(self):
        base = (100 * capacity.GIB, 20 * capacity.GIB, 8 * capacity.GIB, 0, 0)
        self.assertTrue(capacity.check_capacity(*base, io_some=20.1))
        self.assertTrue(capacity.check_capacity(*base, io_full=15.1))
        self.assertTrue(capacity.check_capacity(*base, io_full=float("nan")))
        self.assertEqual(capacity.check_capacity(*base, io_some=1, io_full=1), [])


if __name__ == "__main__":
    unittest.main()
