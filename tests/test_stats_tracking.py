"""Tests for the guild stats/tracking writers and the VirusTotal rate limiter."""

from __future__ import annotations

import json
import unittest
from unittest import mock

import linkguardian.stats as lg_stats
from linkguardian.constants import RATE_LIMIT, TIME_WINDOW
from tests.helpers import CogTestCase


class BumpStatsTests(CogTestCase):
    def test_creates_stats_on_first_bump(self):
        self.run_async(self.cog._bump_stats(self.guild, {"messages_scanned": 2}, block_reason="tls"))
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["messages_scanned"], 2)
        self.assertEqual(stats["block_reasons"]["tls"], 1)
        self.assertEqual(stats["block_reasons"]["denylist"], 0)
        self.assertIsInstance(stats["since"], int)

    def test_increments_existing_values(self):
        self.preload(scan_stats=json.dumps({"since": 100, "links_scanned": 5}))
        self.run_async(
            self.cog._bump_stats(
                self.guild,
                {"links_scanned": 3, "threats_found": 1},
                punishment="ban",
            )
        )
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["since"], 100)
        self.assertEqual(stats["links_scanned"], 8)
        self.assertEqual(stats["threats_found"], 1)
        self.assertEqual(stats["punishments"]["ban"], 1)
        self.assertEqual(stats["punishments"]["jail"], 0)

    def test_new_reason_labels_are_added(self):
        self.run_async(self.cog._bump_stats(self.guild, block_reason="brand-new"))
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["block_reasons"]["brand-new"], 1)


class RecordLinksTests(CogTestCase):
    def test_counts_and_bumps_scan_stats(self):
        self.preload_hits({"a.example": {"count": 2, "last_seen": 5}})
        self.run_async(self.cog._record_links(self.guild, {"https://a.example/x", "b.example"}))

        # Recording only buffers: nothing has hit storage yet…
        self.assertEqual(self.hits_storage(), {"a.example": {"count": 2, "last_seen": 5}})
        self.assertEqual(self.pending_hits()["b.example"]["count"], 1)

        self.flush_hits()
        hits = self.hits_storage()
        self.assertEqual(hits["a.example"]["count"], 3)
        self.assertIn("b.example", hits)
        self.assertEqual(hits["b.example"]["count"], 1)
        self.assertIn("last_seen", hits["b.example"])
        self.assertEqual(self.pending_hits(), {})

        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["messages_scanned"], 1)
        self.assertEqual(stats["links_scanned"], 2)

    def test_buffered_hits_are_visible_in_reads(self):
        self.run_async(self.cog._record_links(self.guild, {"pending.example"}))
        hits = self.run_async(self.cog._load_link_hits(self.guild.id))
        self.assertEqual(hits["pending.example"]["count"], 1)

    def test_host_normalisation_applied(self):
        self.run_async(
            self.cog._record_links(
                self.guild, {"HTTPS://WWW.Example.COM/path", "8.8.8.8"}
            )
        )
        self.flush_hits()
        hits = self.hits_storage()
        self.assertEqual(set(hits), {"www.example.com", "8.8.8.8"})

    def test_trims_to_max_tracked_links(self):
        self.preload_hits(
            {
                "hot.example": {"count": 5, "last_seen": 3},
                "warm.example": {"count": 4, "last_seen": 2},
            }
        )
        with mock.patch.object(lg_stats, "MAX_TRACKED_LINKS", 2):
            self.run_async(self.cog._record_links(self.guild, {"cold.example"}))
            self.flush_hits()

        hits = self.hits_storage()
        self.assertEqual(set(hits), {"hot.example", "warm.example"})

    def test_trim_keeps_new_host_when_it_beats_old_counts(self):
        self.preload_hits(
            {
                "warm.example": {"count": 4, "last_seen": 2},
                "weak.example": {"count": 0, "last_seen": 1},
            }
        )
        with mock.patch.object(lg_stats, "MAX_TRACKED_LINKS", 2):
            # "new.example" joins with count 1, outranking "weak.example".
            self.run_async(self.cog._record_links(self.guild, {"new.example"}))
            self.flush_hits()

        hits = self.hits_storage()
        self.assertEqual(set(hits), {"warm.example", "new.example"})


class MarkFlaggedTests(CogTestCase):
    def test_marks_existing_host(self):
        self.preload_hits({"evil.example": {"count": 2, "last_seen": 7}})
        self.run_async(self.cog._mark_flagged(self.guild, "http://evil.example/x"))
        self.flush_hits()
        entry = self.hits_storage()["evil.example"]
        self.assertTrue(entry["flagged"])
        self.assertEqual(entry["count"], 2)

    def test_creates_entry_for_unknown_host(self):
        self.run_async(self.cog._mark_flagged(self.guild, "https://brand-new.example/"))
        self.flush_hits()
        entry = self.hits_storage()["brand-new.example"]
        self.assertEqual(entry["count"], 0)
        self.assertTrue(entry["flagged"])


class RateLimiterTests(CogTestCase):
    def test_window_allows_up_to_limit_then_blocks(self):
        self.patch_time()
        results = [self.run_async(self.cog._rate_limited(self.guild)) for _ in range(5)]
        self.assertEqual(results[: RATE_LIMIT], [False] * RATE_LIMIT)
        self.assertTrue(results[RATE_LIMIT])

    def test_window_slides(self):
        clock = self.patch_time()
        for _ in range(RATE_LIMIT):
            self.run_async(self.cog._rate_limited(self.guild))
        self.assertTrue(self.run_async(self.cog._rate_limited(self.guild)))

        clock.advance(TIME_WINDOW + 1)
        self.assertFalse(self.run_async(self.cog._rate_limited(self.guild)))
        self.assertEqual(len(self.cog._rate_tracker[self.guild.id]), 1)

    def test_guilds_tracked_independently(self):
        self.patch_time()
        for _ in range(RATE_LIMIT):
            self.run_async(self.cog._rate_limited(self.guild))
        other = type("G", (), {"id": 555})()
        self.assertFalse(self.run_async(self.cog._rate_limited(other)))


if __name__ == "__main__":
    unittest.main()
