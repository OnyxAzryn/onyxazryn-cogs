"""Tests for the main message-scanning pipeline (check_links / _check_address)."""

from __future__ import annotations

import base64
import unittest
from unittest import mock

import linkguardian.linkguardian as lg
from tests.helpers import (
    CogTestCase,
    make_cfg,
    make_message,
    make_snapshot,
    vt_attributes,
)


class CheckLinksGuardTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.check_address = mock.patch.object(
            self.cog, "_check_address", mock.AsyncMock(return_value=True)
        ).start()
        self.addCleanup(mock.patch.stopall)

    def test_dm_ignored(self):
        self.preload(enabled=True)
        message = make_message(None, self.member, content="http://random.example.org")
        message.guild = None
        self.run_async(self.cog.check_links(message))
        self.check_address.assert_not_awaited()

    def test_bot_author_ignored(self):
        self.preload(enabled=True)
        self.member.bot = True
        self.message.content = "http://random.example.org"
        self.run_async(self.cog.check_links(self.message))
        self.check_address.assert_not_awaited()

    def test_disabled_guild_ignored(self):
        self.preload(enabled=False)
        self.message.content = "http://random.example.org"
        self.run_async(self.cog.check_links(self.message))
        self.check_address.assert_not_awaited()

    def test_missing_api_key_aborts(self):
        self.bot.get_shared_api_tokens = mock.AsyncMock(return_value={})
        self.preload(enabled=True)
        self.message.content = "http://random.example.org"
        self.run_async(self.cog.check_links(self.message))
        self.check_address.assert_not_awaited()

    def test_no_addresses_returns_early(self):
        self.preload(enabled=True)
        self.message.content = "nothing to see here"
        self.run_async(self.cog.check_links(self.message))
        self.check_address.assert_not_awaited()
        self.assertEqual(self.hits_storage(), {})

    def test_stops_after_budget_exhausted(self):
        self.preload(enabled=True)
        self.message.content = (
            "http://one.example http://two.example http://three.example"
        )
        self.check_address.return_value = False
        self.run_async(self.cog.check_links(self.message))
        self.assertEqual(self.check_address.await_count, 1)


class CheckLinksTrackingTests(CogTestCase):
    def setUp(self):
        super().setUp()
        mock.patch.object(self.cog, "_check_address", mock.AsyncMock(return_value=True)).start()
        mock.patch.object(
            self.cog, "_check_tls_certificate", mock.AsyncMock(return_value=None)
        ).start()
        self.addCleanup(mock.patch.stopall)
        self.preload(enabled=True)

    def test_records_hits_when_tracking_enabled(self):
        self.message.content = "http://tracked.example/a http://other.example"
        self.run_async(self.cog.check_links(self.message))
        self.flush_hits()
        hits = self.hits_storage()
        self.assertEqual(set(hits), {"tracked.example", "other.example"})
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["messages_scanned"], 1)
        self.assertEqual(stats["links_scanned"], 2)

    def test_no_records_when_tracking_disabled(self):
        self.preload(track_links=False)
        self.message.content = "http://tracked.example/a"
        self.run_async(self.cog.check_links(self.message))
        self.assertEqual(self.hits_storage(), {})
        self.assertEqual(self.pending_hits(), {})
        self.assertIsNone(self.dump("scan_stats"))


class CheckLinksForwardingTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.bad_link = mock.patch.object(
            self.cog, "handle_bad_link", mock.AsyncMock()
        ).start()
        self.addCleanup(mock.patch.stopall)
        self.preload(enabled=True)

    def test_forwarded_denylisted_link_flagged_as_forward(self):
        self.message.message_snapshots = [make_snapshot("look: http://evil.example/x")]
        self.run_async(self.cog.check_links(self.message))
        self.bad_link.assert_awaited_once()
        self.assertTrue(self.bad_link.await_args.kwargs["forwarded"])

    def test_address_in_both_content_and_forward_not_forward_only(self):
        self.message.content = "http://evil.example/x"
        self.message.message_snapshots = [make_snapshot("http://evil.example/x")]
        self.run_async(self.cog.check_links(self.message))
        self.bad_link.assert_awaited_once()
        self.assertFalse(self.bad_link.await_args.kwargs["forwarded"])

    def test_forward_scanning_disabled(self):
        self.preload(scan_forwards=False)
        self.message.message_snapshots = [make_snapshot("http://evil.example/x")]
        self.run_async(self.cog.check_links(self.message))
        self.bad_link.assert_not_awaited()


class CheckLinksExpansionTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.expand = mock.patch.object(
            self.cog, "_expand_url", mock.AsyncMock(return_value="https://final.example/x")
        ).start()
        self.check_address = mock.patch.object(
            self.cog, "_check_address", mock.AsyncMock(return_value=True)
        ).start()
        self.bad_link = mock.patch.object(
            self.cog, "handle_bad_link", mock.AsyncMock()
        ).start()
        self.addCleanup(mock.patch.stopall)
        self.preload(enabled=True)

    def test_shortener_is_expanded_before_check(self):
        self.message.content = "http://bit.ly/abc"
        self.run_async(self.cog.check_links(self.message))
        self.expand.assert_awaited_once_with("http://bit.ly/abc")
        args, kwargs = self.check_address.await_args
        self.assertEqual(args[2], "https://final.example/x")

    def test_non_shortener_link_is_expanded(self):
        # Open redirect: the posted host is no shortener, so its chain must
        # still be followed or the real destination is never checked.
        self.message.content = "http://plain-host.example/redirect?to=x"
        self.run_async(self.cog.check_links(self.message))
        self.expand.assert_awaited_once_with("http://plain-host.example/redirect?to=x")
        args, _ = self.check_address.await_args
        self.assertEqual(args[2], "https://final.example/x")

    def test_allowlisted_host_is_expanded(self):
        # Being allowlisted must not vouch for a redirect target, trusted
        # open redirectors included.
        self.message.content = "https://github.com/redirect?to=x"
        self.run_async(self.cog.check_links(self.message))
        self.expand.assert_awaited_once_with("https://github.com/redirect?to=x")
        args, _ = self.check_address.await_args
        self.assertEqual(args[2], "https://final.example/x")

    def test_bare_ip_is_not_expanded(self):
        self.message.content = "9.9.9.9"
        self.run_async(self.cog.check_links(self.message))
        self.expand.assert_not_awaited()
        args, _ = self.check_address.await_args
        self.assertEqual(args[2], "9.9.9.9")

    def test_expansion_counted_in_stats(self):
        self.message.content = "http://bit.ly/abc"
        self.run_async(self.cog.check_links(self.message))
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["links_expanded"], 1)

    def test_unchanged_expansion_not_counted_in_stats(self):
        self.expand.return_value = "http://plain-host.example/page"
        self.message.content = "http://plain-host.example/page"
        self.run_async(self.cog.check_links(self.message))
        self.expand.assert_awaited_once()
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["links_expanded"], 0)
        args, _ = self.check_address.await_args
        self.assertEqual(args[2], "http://plain-host.example/page")

    def test_expansion_disabled_checks_url_directly(self):
        self.preload(expand_links=False)
        self.message.content = "http://bit.ly/abc"
        self.run_async(self.cog.check_links(self.message))
        self.expand.assert_not_awaited()
        args, _ = self.check_address.await_args
        self.assertEqual(args[2], "http://bit.ly/abc")

    def test_denylisted_shortener_blocks_without_expansion(self):
        self.message.content = "http://hld.li/abc"
        self.run_async(self.cog.check_links(self.message))
        self.expand.assert_not_awaited()
        self.check_address.assert_not_awaited()
        self.bad_link.assert_awaited_once()
        kwargs = self.bad_link.await_args.kwargs
        self.assertEqual(kwargs["block_reason"], "denylist")
        self.assertEqual(self.bad_link.await_args.args[5], "hld.li")

    def test_denylisted_non_shortener_blocks_without_expansion(self):
        # A denylisted host on any domain blocks before a single request, and
        # expansion must never mask it with a clean redirect target.
        self.message.content = "http://evil.example/landing"
        self.run_async(self.cog.check_links(self.message))
        self.expand.assert_not_awaited()
        self.check_address.assert_not_awaited()
        self.bad_link.assert_awaited_once()
        kwargs = self.bad_link.await_args.kwargs
        self.assertEqual(kwargs["block_reason"], "denylist")
        self.assertEqual(self.bad_link.await_args.args[5], "evil.example")


class CheckAddressTrustListTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.bad_link = mock.patch.object(
            self.cog, "handle_bad_link", mock.AsyncMock()
        ).start()
        self.get_vt = mock.patch.object(
            self.cog, "_get_vt_attributes", mock.AsyncMock(return_value=None)
        ).start()
        self.check_tls = mock.patch.object(
            self.cog, "_check_tls_certificate", mock.AsyncMock(return_value=None)
        ).start()
        self.addCleanup(mock.patch.stopall)

    def test_denylisted_host_blocks_without_vt(self):
        result = self.run_async(
            self.cog._check_address(
                self.guild, self.message, "http://evil.example/x", {"x-apikey": "k"}, make_cfg()
            )
        )
        self.assertTrue(result)
        self.get_vt.assert_not_awaited()
        call = self.bad_link.await_args
        self.assertEqual(call.args[2:6], (1, 0, 1, "evil.example"))
        self.assertEqual(call.args[6], ["Denylist"])
        self.assertEqual(call.kwargs["block_reason"], "denylist")

    def test_allowlisted_host_allowed_without_vt(self):
        result = self.run_async(
            self.cog._check_address(
                self.guild, self.message, "https://github.com/some/repo", {}, make_cfg()
            )
        )
        self.assertTrue(result)
        self.bad_link.assert_not_awaited()
        self.get_vt.assert_not_awaited()

    def test_forwarded_flag_propagated(self):
        self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "http://evil.example/x",
                {},
                make_cfg(),
                forwarded=True,
            )
        )
        self.assertTrue(self.bad_link.await_args.kwargs["forwarded"])


class CheckAddressTlsTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.bad_link = mock.patch.object(
            self.cog, "handle_bad_link", mock.AsyncMock()
        ).start()
        self.get_vt = mock.patch.object(
            self.cog, "_get_vt_attributes", mock.AsyncMock(return_value=None)
        ).start()
        self.check_tls = mock.patch.object(
            self.cog, "_check_tls_certificate", mock.AsyncMock(return_value="certificate expired")
        ).start()
        self.rate_limited = mock.patch.object(
            self.cog, "_rate_limited", mock.AsyncMock(return_value=False)
        ).start()
        self.addCleanup(mock.patch.stopall)

    def test_tls_failure_blocks_before_vt(self):
        result = self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/page",
                {},
                make_cfg(),
            )
        )
        self.assertTrue(result)
        self.get_vt.assert_not_awaited()
        call = self.bad_link.await_args
        self.assertEqual(call.args[6], ["TLS: certificate expired"])
        self.assertEqual(call.kwargs["block_reason"], "tls")

    def test_tls_checks_disabled_skips_validation(self):
        result = self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/page",
                {},
                make_cfg(tls_checks=False),
            )
        )
        self.assertTrue(result)
        self.check_tls.assert_not_awaited()
        self.bad_link.assert_not_awaited()
        self.get_vt.assert_awaited_once()


class CheckAddressVtTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.bad_link = mock.patch.object(
            self.cog, "handle_bad_link", mock.AsyncMock()
        ).start()
        self.get_vt = mock.patch.object(
            self.cog, "_get_vt_attributes", mock.AsyncMock(return_value=None)
        ).start()
        self.check_tls = mock.patch.object(
            self.cog, "_check_tls_certificate", mock.AsyncMock(return_value=None)
        ).start()
        self.rate_limited = mock.patch.object(
            self.cog, "_rate_limited", mock.AsyncMock(return_value=False)
        ).start()
        self.addCleanup(mock.patch.stopall)

    def test_url_lookup_uses_fragmentless_base64_id(self):
        self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/page#section",
                {"x-apikey": "k"},
                make_cfg(),
            )
        )
        requested_url = self.get_vt.await_args.args[1]
        expected_id = base64.urlsafe_b64encode(
            b"https://unknown.example/page"
        ).decode().rstrip("=")
        self.assertEqual(requested_url, f"{lg.VIRUS_TOTAL_API}/urls/{expected_id}")

    def test_ip_lookup_uses_ip_endpoint(self):
        self.run_async(
            self.cog._check_address(
                self.guild, self.message, "9.9.9.9", {}, make_cfg()
            )
        )
        requested_url = self.get_vt.await_args.args[1]
        self.assertEqual(requested_url, f"{lg.VIRUS_TOTAL_API}/ip_addresses/9.9.9.9")

    def test_malicious_report_blocks_and_caches_verdict(self):
        self.get_vt.return_value = vt_attributes(malicious=["Avast"], clean=9)
        result = self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/mal",
                {},
                make_cfg(),
            )
        )
        self.assertTrue(result)
        self.bad_link.assert_awaited_once()
        call = self.bad_link.await_args
        self.assertEqual(call.args[2:5], (1, 0, 10))
        self.assertEqual(call.args[6], ["Avast"])
        cached = self.cog._verdict_cache["https://unknown.example/mal"]
        self.assertEqual(cached["malicious"], 1)
        self.assertEqual(cached["suspicious"], 0)

    def test_clean_report_allows_and_caches_verdict(self):
        self.get_vt.return_value = vt_attributes(clean=10)
        result = self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/ok",
                {},
                make_cfg(),
            )
        )
        self.assertTrue(result)
        self.bad_link.assert_not_awaited()
        cached = self.cog._verdict_cache["https://unknown.example/ok"]
        self.assertEqual(cached["malicious"], 0)
        self.assertEqual(cached["suspicious"], 0)

    def test_suspicious_at_threshold_blocks(self):
        self.get_vt.return_value = vt_attributes(suspicious=["A", "B"], clean=8)
        self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/s",
                {},
                make_cfg(threshold=2),
            )
        )
        self.bad_link.assert_awaited_once()

    def test_suspicious_below_threshold_allows(self):
        self.get_vt.return_value = vt_attributes(suspicious=["A"], clean=9)
        self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/s",
                {},
                make_cfg(threshold=2),
            )
        )
        self.bad_link.assert_not_awaited()

    def test_missing_report_skips_verdict(self):
        self.get_vt.return_value = None
        result = self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/none",
                {},
                make_cfg(),
            )
        )
        self.assertTrue(result)
        self.bad_link.assert_not_awaited()
        self.assertNotIn("unknown.example", self.cog.seen_links)

    def test_rate_limit_exhausted_returns_false(self):
        self.rate_limited.return_value = True
        result = self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/x",
                {},
                make_cfg(),
            )
        )
        self.assertFalse(result)
        self.get_vt.assert_not_awaited()

    def test_vt_url_prefers_report_url_in_block(self):
        attributes = vt_attributes(malicious=["Avast"], url="https://final.example/real")
        self.get_vt.return_value = attributes
        self.run_async(
            self.cog._check_address(
                self.guild,
                self.message,
                "https://unknown.example/redirect",
                {},
                make_cfg(),
            )
        )
        self.assertEqual(self.bad_link.await_args.args[5], "https://final.example/real")


if __name__ == "__main__":
    unittest.main()
