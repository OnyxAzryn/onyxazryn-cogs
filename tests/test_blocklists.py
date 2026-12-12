"""Tests for upstream blocklist loading, refresh, sanity gates and commands."""

from __future__ import annotations

import json
import time
import unittest

import linkguardian.linkguardian as lg
from linkguardian.constants import BLOCKLIST_MAX_BYTES
from tests.helpers import CogTestCase, FakeResponse, FakeSession, make_ctx


def hosts_body(entries: list) -> bytes:
    return "".join(f"0.0.0.0 {e}\n" for e in entries).encode()


class LoadTests(CogTestCase):
    def test_cache_preferred_over_bundled(self):
        # A bundled snapshot with the same name must never override the
        # fetched copy in the cog data directory.
        (self.data_dir / "hosts.txt").write_text(
            "0.0.0.0 bundled.example\n", encoding="utf-8"
        )
        cog = lg.LinkGuardian(self.bot)
        self.assertNotIn("bundled.example", cog.seen_links)
        self.assertTrue(cog.seen_links["evil.example"])

    def test_bundled_fallback_when_no_cache(self):
        (self.data_dir / "hosts.txt").write_text(
            "0.0.0.0 fallback.example\n", encoding="utf-8"
        )
        (self.cog_data_dir / "blocklists" / "hosts.txt").unlink()
        cog = lg.LinkGuardian(self.bot)
        self.assertTrue(cog.seen_links["fallback.example"])
        self.assertNotIn("evil.example", cog.seen_links)

    def test_source_missing_everywhere_is_tolerated(self):
        for name in ("hosts.txt", "tif.txt", "ultimate.txt", "ips.txt"):
            (self.cog_data_dir / "blocklists" / name).unlink()
        cog = lg.LinkGuardian(self.bot)
        self.assertEqual(cog._deny_count, 0)
        self.assertFalse(cog.seen_links["example.com"])


class RefreshTests(CogTestCase):
    def meta(self) -> dict:
        return json.loads(self.cog.config.dump_global("blocklists_meta") or "{}")

    def test_updated_replaces_entries_and_swaps(self):
        self.cog._http = FakeSession(
            [
                FakeResponse(
                    body=hosts_body(["new.example", "new2.example"]),
                    headers={"ETag": '"abc"'},
                )
            ]
        )
        old_map = self.cog.seen_links
        results = self.run_async(self.cog._refresh_blocklists(["hosts.txt"]))
        self.assertEqual(results, {"hosts.txt": "updated"})
        # New content is active; the swap is a fresh dict, and the old one
        # stays intact for readers that grabbed it mid-scan.
        self.assertIsNot(self.cog.seen_links, old_map)
        self.assertEqual(self.cog._lookup_trust_list("new.example"), ("new.example", True))
        self.assertIsNone(self.cog._lookup_trust_list("evil.example"))
        self.assertTrue(old_map["evil.example"])
        self.assertEqual(
            (self.cog_data_dir / "blocklists" / "hosts.txt").read_text(encoding="utf-8"),
            "0.0.0.0 new.example\n0.0.0.0 new2.example\n",
        )
        entry = self.meta()["hosts.txt"]
        self.assertEqual(entry["etag"], '"abc"')
        self.assertEqual(entry["entries"], 2)
        self.assertIsNone(entry["error"])
        self.assertEqual(self.cog._blocklist_counts["hosts.txt"], 2)

    def test_304_keeps_files_and_advances_fetched_at(self):
        started = time.time()
        self.preload_global(
            blocklists_meta=json.dumps(
                {"hosts.txt": {"etag": '"abc"', "fetched_at": started - 100000, "entries": 4}}
            )
        )
        self.cog._http = FakeSession([FakeResponse(status=304)])
        results = self.run_async(self.cog._refresh_blocklists(["hosts.txt"]))
        self.assertEqual(results, {"hosts.txt": "unchanged"})
        _, kwargs = self.cog._http.calls[0]
        self.assertEqual(kwargs["headers"]["If-None-Match"], '"abc"')
        # Nothing rewritten, entry count untouched, freshness advanced.
        self.assertIn("evil.example", (self.cog_data_dir / "blocklists" / "hosts.txt").read_text())
        entry = self.meta()["hosts.txt"]
        self.assertEqual(entry["entries"], 4)
        self.assertGreater(entry["fetched_at"], started - 1)

    def test_conditional_headers_only_when_cached_file_exists(self):
        self.preload_global(
            blocklists_meta=json.dumps({"hosts.txt": {"etag": '"abc"', "fetched_at": 1, "entries": 1}})
        )
        (self.cog_data_dir / "blocklists" / "hosts.txt").unlink()
        self.cog._http = FakeSession([FakeResponse(body=hosts_body(["full.example"]))])
        results = self.run_async(self.cog._refresh_blocklists(["hosts.txt"]))
        self.assertEqual(results, {"hosts.txt": "updated"})
        _, kwargs = self.cog._http.calls[0]
        self.assertNotIn("If-None-Match", kwargs["headers"])

    def test_collapse_rejected_keeps_previous_list(self):
        self.preload_global(
            blocklists_meta=json.dumps(
                {"hosts.txt": {"etag": '"abc"', "fetched_at": 100, "entries": 1000}}
            )
        )
        self.cog._http = FakeSession([FakeResponse(body=hosts_body(["tiny.example"]))])
        results = self.run_async(self.cog._refresh_blocklists(["hosts.txt"]))
        self.assertEqual(results, {"hosts.txt": "failed"})
        # Previous list, file and validators survive; only the error is recorded.
        self.assertIsNone(self.cog._lookup_trust_list("tiny.example"))
        self.assertEqual(self.cog._lookup_trust_list("evil.example"), ("evil.example", True))
        self.assertIn("evil.example", (self.cog_data_dir / "blocklists" / "hosts.txt").read_text())
        entry = self.meta()["hosts.txt"]
        self.assertEqual(entry["etag"], '"abc"')
        self.assertEqual(entry["entries"], 1000)
        self.assertIn("collapsed", entry["error"])

    def test_http_error_keeps_previous(self):
        self.cog._http = FakeSession([FakeResponse(status=404, reason="Not Found")])
        results = self.run_async(self.cog._refresh_blocklists(["hosts.txt"]))
        self.assertEqual(results, {"hosts.txt": "failed"})
        self.assertIn("404", self.meta()["hosts.txt"]["error"])
        self.assertEqual(self.cog._lookup_trust_list("evil.example"), ("evil.example", True))

    def test_declared_size_cap(self):
        self.cog._http = FakeSession(
            [FakeResponse(headers={"Content-Length": str(BLOCKLIST_MAX_BYTES + 1)})]
        )
        results = self.run_async(self.cog._refresh_blocklists(["hosts.txt"]))
        self.assertEqual(results, {"hosts.txt": "failed"})
        self.assertIn("exceeds cap", self.meta()["hosts.txt"]["error"])

    def test_empty_body_rejected(self):
        self.cog._http = FakeSession([FakeResponse(body=b"")])
        results = self.run_async(self.cog._refresh_blocklists(["hosts.txt"]))
        self.assertEqual(results, {"hosts.txt": "failed"})
        self.assertIn("no entries", self.meta()["hosts.txt"]["error"])

    def test_ip_format_updated(self):
        self.cog._http = FakeSession([FakeResponse(body=b"# upstream\n9.9.9.9\n")])
        results = self.run_async(self.cog._refresh_blocklists(["ips.txt"]))
        self.assertEqual(results, {"ips.txt": "updated"})
        # The source is replaced wholesale, but the other sources survive.
        self.assertEqual(self.cog._lookup_trust_list("9.9.9.9"), ("9.9.9.9", True))
        self.assertIsNone(self.cog._lookup_trust_list("1.2.3.4"))
        self.assertEqual(self.cog._lookup_trust_list("evil.example"), ("evil.example", True))

    def test_ip_format_bad_ratio_rejected(self):
        self.cog._http = FakeSession([FakeResponse(body=b"1.2.3.4\nnot-an-ip\ngarbage\n")])
        results = self.run_async(self.cog._refresh_blocklists(["ips.txt"]))
        self.assertEqual(results, {"ips.txt": "failed"})
        self.assertIn("valid IP", self.meta()["ips.txt"]["error"])

    def test_network_error_recorded(self):
        self.cog._http = FakeSession([ConnectionError("boom")])
        results = self.run_async(self.cog._refresh_blocklists(["hosts.txt"]))
        self.assertEqual(results, {"hosts.txt": "failed"})
        self.assertIn("boom", self.meta()["hosts.txt"]["error"])

    def test_all_sources_fetched_in_order(self):
        self.cog._http = FakeSession(
            [FakeResponse(body=hosts_body([f"s{i}a.example", f"s{i}b.example"])) for i in range(4)]
        )
        results = self.run_async(self.cog._refresh_blocklists())
        self.assertEqual(len(results), 4)
        self.assertTrue(all(status == "updated" for status in results.values()))
        self.assertEqual(len(self.cog._http.calls), 4)


class StalenessTests(CogTestCase):
    def test_missing_meta_is_stale(self):
        self.assertTrue(self.cog._blocklist_is_stale("hosts.txt", {}, time.time(), 3600))

    def test_fresh_entry_is_not_stale(self):
        meta = {"hosts.txt": {"fetched_at": time.time() - 60}}
        self.assertFalse(self.cog._blocklist_is_stale("hosts.txt", meta, time.time(), 3600))

    def test_old_entry_is_stale(self):
        meta = {"hosts.txt": {"fetched_at": time.time() - 4000}}
        self.assertTrue(self.cog._blocklist_is_stale("hosts.txt", meta, time.time(), 3600))

    def test_corrupt_meta_starts_fresh(self):
        self.preload_global(blocklists_meta="{not json")
        self.assertEqual(self.run_async(self.cog._get_blocklist_meta()), {})


class BlocklistCommandTests(CogTestCase):
    def test_interval_default_shown(self):
        ctx = make_ctx(self.guild, self.bot)
        self.run_async(self.cog.blocklist_interval(ctx))
        self.assertIn("24.0 hours", ctx.send.await_args.args[0])

    def test_interval_set(self):
        ctx = make_ctx(self.guild, self.bot)
        self.run_async(self.cog.blocklist_interval(ctx, 6))
        self.assertEqual(self.dump_global("blocklist_refresh_interval"), 6 * 3600)
        self.assertIn("6 hour(s)", ctx.send.await_args.args[0])

    def test_interval_rejects_out_of_range(self):
        for hours in (0, 169):
            ctx = make_ctx(self.guild, self.bot)
            self.run_async(self.cog.blocklist_interval(ctx, hours))
            self.assertIn("between 1 and 168", ctx.send.await_args.args[0])
            self.assertIsNone(self.dump_global("blocklist_refresh_interval"))

    def test_status_embed_lists_sources(self):
        self.preload_global(
            blocklists_meta=json.dumps(
                {
                    "hosts.txt": {
                        "fetched_at": time.time() - 90,
                        "entries": 42,
                        "error": "ValueError: boom",
                    }
                }
            )
        )
        ctx = make_ctx(self.guild, self.bot)
        self.run_async(self.cog.blocklist_status(ctx))
        embed = self.sent_embed(ctx.send)
        self.assertEqual(self.field(embed, "hosts.txt"), "42 entries · fetched 1m ago · ❌ last refresh failed: ValueError: boom")
        self.assertEqual(self.field(embed, "tif.txt"), "0 entries · fetched never · ✅ OK")
        self.assertIn(f"Denylist: {self.cog._deny_count}", self.field(embed, "Active in memory"))

    def test_update_command_refreshes_everything(self):
        self.cog._http = FakeSession(
            [FakeResponse(body=hosts_body([f"s{i}a.example", f"s{i}b.example"])) for i in range(4)]
        )
        ctx = make_ctx(self.guild, self.bot)
        self.run_async(self.cog.blocklist_update(ctx))
        final = ctx.send.await_args_list[-1].args[0]
        self.assertIn("refresh complete", final)
        for name in ("hosts.txt", "tif.txt", "ultimate.txt", "ips.txt"):
            self.assertIn(name, final)


class LifecycleTests(CogTestCase):
    def test_cog_load_starts_blocklist_loop_and_unload_stops_it(self):
        async def scenario():
            await self.cog.cog_load()
            self.assertIsNotNone(self.cog._blocklist_refresh_task)
            await self.cog.cog_unload()
            self.assertIsNone(self.cog._blocklist_refresh_task)

        self.run_async(scenario())


if __name__ == "__main__":
    unittest.main()
