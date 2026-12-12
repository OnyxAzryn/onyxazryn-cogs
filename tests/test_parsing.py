"""Tests for the stored-payload parsing and small formatting helpers."""

from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta

import linkguardian.linkguardian as lg
from tests.helpers import CogTestCase

UTC_ZERO = datetime(2024, 1, 1, tzinfo=UTC)


class ParseLinkHitsTests(unittest.TestCase):
    _parse = staticmethod(lg.LinkGuardian._parse_link_hits)

    def test_none_returns_empty(self):
        self.assertEqual(self._parse(None), {})

    def test_empty_string_returns_empty(self):
        self.assertEqual(self._parse(""), {})

    def test_invalid_json_returns_empty(self):
        self.assertEqual(self._parse("not json"), {})

    def test_json_list_returns_empty(self):
        self.assertEqual(self._parse('["a", "b"]'), {})

    def test_json_dict_returns_content(self):
        raw = json.dumps({"evil.example": {"count": 3, "last_seen": 42}})
        self.assertEqual(self._parse(raw), {"evil.example": {"count": 3, "last_seen": 42}})

    def test_dict_input_returns_copy(self):
        original = {"a.example": {"count": 1}}
        parsed = self._parse(original)
        parsed["b.example"] = {"count": 2}
        self.assertNotIn("b.example", original)


class ParseScanStatsTests(CogTestCase):
    def test_empty_gives_defaults(self):
        stats = self.cog._parse_scan_stats("")
        for key in (
            "messages_scanned",
            "links_scanned",
            "links_expanded",
            "threats_found",
            "actions_taken",
        ):
            self.assertEqual(stats[key], 0)
        self.assertEqual(
            stats["block_reasons"],
            {"denylist": 0, "tls": 0, "virustotal": 0, "ssrf": 0},
        )
        self.assertEqual(stats["punishments"], {"ban": 0, "jail": 0, "warn": 0})
        self.assertIsInstance(stats["since"], int)
        self.assertGreater(stats["since"], 0)

    def test_json_string_merges_known_keys(self):
        raw = json.dumps(
            {
                "since": 1000,
                "messages_scanned": 12,
                "block_reasons": {"denylist": 4, "custom": 2},
            }
        )
        stats = self.cog._parse_scan_stats(raw)
        self.assertEqual(stats["since"], 1000)
        self.assertEqual(stats["messages_scanned"], 12)
        self.assertEqual(stats["links_scanned"], 0)
        self.assertEqual(stats["block_reasons"]["denylist"], 4)
        self.assertEqual(stats["block_reasons"]["custom"], 2)
        self.assertEqual(stats["block_reasons"]["tls"], 0)

    def test_dict_input_supported(self):
        stats = self.cog._parse_scan_stats({"links_scanned": 7})
        self.assertEqual(stats["links_scanned"], 7)

    def test_garbage_string_gives_defaults(self):
        self.assertEqual(
            self.cog._parse_scan_stats("garbage")["messages_scanned"],
            self.cog._default_scan_stats()["messages_scanned"],
        )

    def test_non_int_values_ignored(self):
        stats = self.cog._parse_scan_stats({"since": "yesterday", "links_scanned": "many"})
        self.assertIsInstance(stats["since"], int)
        self.assertEqual(stats["links_scanned"], 0)

    def test_default_stats_shape(self):
        stats = self.cog._default_scan_stats()
        self.assertEqual(set(stats), {
            "since",
            "messages_scanned",
            "links_scanned",
            "links_expanded",
            "threats_found",
            "actions_taken",
            "block_reasons",
            "punishments",
        })


class FormatHitLineTests(unittest.TestCase):
    _format = staticmethod(lg.LinkGuardian._format_hit_line)

    def test_plural_count_and_last_seen(self):
        line = self._format(2, "a.example", {"count": 5, "last_seen": 1234})
        self.assertEqual(line, "**2.** `a.example` — 5 hits · last seen <t:1234:R>")

    def test_singular_count(self):
        line = self._format(1, "a.example", {"count": 1, "last_seen": 1234})
        self.assertIn("1 hit ·", line)
        self.assertNotIn("1 hits", line)

    def test_flagged_suffix(self):
        line = self._format(1, "bad.example", {"count": 2, "last_seen": 5, "flagged": True})
        self.assertTrue(line.endswith("· ⚠️ flagged"))

    def test_no_last_seen_omits_timestamp(self):
        line = self._format(1, "a.example", {"count": 1})
        self.assertNotIn("<t:", line)


class UptimeTextTests(CogTestCase):
    def test_minutes_and_seconds(self):
        self.cog._started_at = datetime.now(UTC) - timedelta(seconds=90)
        self.assertEqual(self.cog._uptime_text(), "1m 30s")

    def test_hours_and_minutes(self):
        self.cog._started_at = datetime.now(UTC) - timedelta(hours=2, minutes=5, seconds=10)
        self.assertEqual(self.cog._uptime_text(), "2h 5m")

    def test_days_hours_minutes(self):
        self.cog._started_at = datetime.now(UTC) - timedelta(days=3, hours=1, minutes=2)
        self.assertEqual(self.cog._uptime_text(), "3d 1h 2m")


class StatusTextTests(unittest.TestCase):
    _status = staticmethod(lg.LinkGuardian._status_text)

    def test_enabled(self):
        self.assertEqual(self._status(True), "✅ Enabled")

    def test_disabled(self):
        self.assertEqual(self._status(False), "❌ Disabled")


if __name__ == "__main__":
    unittest.main()
