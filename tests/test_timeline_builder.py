"""Unit tests for soc-timeline-builder v2."""

from __future__ import annotations

import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import timeline_builder as tb  # noqa: E402


class TimelineBuilderTests(unittest.TestCase):
    def test_parse_timestamp_formats(self) -> None:
        self.assertEqual(tb.parse_timestamp("2026-12-27T10:00:00Z").tzinfo, dt.timezone.utc)
        self.assertEqual(tb.parse_timestamp("2026-12-27 12:00:00+02:00").hour, 10)
        self.assertEqual(tb.parse_timestamp("2026-12-27T10:00:00.1234567Z").microsecond, 123456)
        self.assertIsNotNone(tb.parse_timestamp("27/Dec/2026:09:54:12 +0000"))
        self.assertIsNotNone(tb.parse_timestamp("1766829600"))
        self.assertIsNotNone(tb.parse_timestamp("1766829600000"))
        self.assertIsNone(tb.parse_timestamp("not-a-timestamp"))

    def test_sample_data_multi_source_and_web_logs(self) -> None:
        sample_dir = ROOT / "sample_data"
        events, skipped = tb.collect_events([sample_dir])
        self.assertEqual(skipped, [])
        sources = {e["Source"] for e in events}
        self.assertIn("weblog:iis", sources)
        self.assertIn("weblog:http", sources)
        self.assertIn("crowdstrike", sources)
        self.assertIn("fortisiem", sources)
        self.assertIn("mde", sources)
        self.assertIn("triage:process", sources)

        pivot = tb.parse_timestamp("2026-12-27T09:57:00Z")
        windowed = tb.filter_events(
            events,
            start=pivot - dt.timedelta(minutes=5),
            end=pivot + dt.timedelta(minutes=6),
        )
        self.assertTrue(all("T09:" in e["TimeUtc"] or "T10:02:" in e["TimeUtc"] for e in windowed))
        self.assertTrue(any(e["Severity"] == "HIGH" for e in windowed))

    def test_tactic_filter_and_ioc_extraction(self) -> None:
        events = [
            tb.make_event(
                tb.parse_timestamp("2026-12-27T10:00:00Z"),
                "mde",
                "ConnectionSuccess",
                "HOST-1",
                "alice",
                "MEDIUM",
                "powershell.exe -> https://bad-example.invalid/stage",
                "RemoteIP=8.8.8.8 SHA256=" + "a" * 64,
                "mde.csv",
            )
        ]
        iocs = tb.extract_iocs(events)
        types = {i["Type"] for i in iocs}
        self.assertIn("IPv4", types)
        self.assertIn("URL", types)
        self.assertIn("Domain", types)
        self.assertIn("SHA256", types)
        self.assertTrue(any("hxxps://" in i["Defanged"] for i in iocs))

        kept = tb.filter_events(events, tactics=["command-and-control"])
        self.assertEqual(len(kept), 1)

    def test_cli_outputs_all_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            rc = tb.main([str(ROOT / "sample_data"), "-o", str(out_dir), "--dedup"])
            self.assertEqual(rc, 0)
            for fname in ("timeline.csv", "timeline.jsonl", "timeline.html", "summary.md", "iocs.csv", "iocs.json"):
                self.assertTrue((out_dir / fname).exists(), f"Missing {fname}")
            html_text = (out_dir / "timeline.html").read_text(encoding="utf-8")
            self.assertIn("Activity Histogram", html_text)
            self.assertIn("Export Filtered CSV", html_text)


if __name__ == "__main__":
    unittest.main()
