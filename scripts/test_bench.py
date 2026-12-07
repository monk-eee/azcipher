# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Offline tests for the portable benchmark CLI and reports."""

from contextlib import redirect_stderr
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest


spec = importlib.util.spec_from_file_location("bench", Path(__file__).with_name("bench-azcipher.py"))
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class BenchmarkTests(unittest.TestCase):
    def test_interpolated_percentiles(self):
        self.assertEqual(bench.percentiles([100, 0]), {"p50_ms": 50, "p95_ms": 95})
        self.assertEqual(bench.percentiles([4]), {"p50_ms": 4, "p95_ms": 4})

    def test_rss_units_and_unavailable_samples(self):
        for platform, text in [
            ("linux", "VmPeak: 12345 kB\nVmRSS:\t2048 kB\n"),
            ("darwin", "   2048\n"),
            ("win32", '"azcipher.exe","42","Console","1","2,048 K"\n'),
            ("win32", '"azcipher.exe","42","Console","1","2.048 K"\n'),
        ]:
            with self.subTest(platform=platform, text=text):
                self.assertEqual(bench.parse_rss(platform, text, 42), 2)
                self.assertIsNone(bench.parse_rss(platform, "unavailable", 42))
        self.assertIsNone(bench.parse_rss("win32", text, 77))

    def test_report_formats(self):
        report = {"startup": {"p50_ms": 1.5, "p95_ms": 2.75}, "rss_mib": None,
                  "operations": {"Secret GET": {"ops_per_sec": 50, "p50_ms": 19, "p95_ms": 22}},
                  "transport": "https", "store": "sqlite", "iterations": 4, "startup_runs": 2}
        self.assertEqual(json.loads(bench.render(report, "json")), report)
        markdown = bench.render(report, "markdown")
        self.assertIn("p50 1.50 ms, p95 2.75 ms", markdown)
        self.assertIn("RSS: unavailable", markdown)
        self.assertIn("| Secret GET | 50.00 | 19.00 | 22.00 |", markdown)

    def test_reject_invalid_arguments(self):
        for extra in [["--iterations", "0"], ["--startup-runs", "-2"], ["--format", "csv"],
                      ["--location", sys.executable], ["--azcipher", str(Path(__file__).parent)]]:
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                bench.arguments(["--azcipher", sys.executable, *extra])
            self.assertEqual(err.exception.code, 2)
