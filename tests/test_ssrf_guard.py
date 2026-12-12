"""Tests for the private-address (SSRF) guard: classification, DNS checks, blocking."""

from __future__ import annotations

import asyncio
import socket
import unittest
from unittest import mock

import linkguardian.linkguardian as lg
from tests.helpers import CogTestCase, make_cfg


class IpClassificationTests(unittest.TestCase):
    _ip = staticmethod(lg.LinkGuardian._ip_is_private)

    def test_private_ranges(self):
        for address in (
            "10.0.0.1",
            "172.16.5.5",
            "192.168.0.1",
            "169.254.169.254",  # link-local: cloud metadata endpoint
            "100.64.0.1",  # CGNAT shared space
            "127.0.0.1",
            "0.0.0.0",
        ):
            with self.subTest(address):
                self.assertTrue(self._ip(address))

    def test_private_ipv6(self):
        for address in ("::1", "::", "fc00::1", "fd12:3456::1", "ff02::1", "fe80::1"):
            with self.subTest(address):
                self.assertTrue(self._ip(address))

    def test_ipv4_mapped_ipv6_uses_mapped_address(self):
        self.assertTrue(self._ip("::ffff:127.0.0.1"))
        self.assertFalse(self._ip("::ffff:8.8.8.8"))

    def test_ipv6_zone_id_stripped(self):
        self.assertTrue(self._ip("fe80::1%eth0"))

    def test_public_addresses(self):
        for address in (
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "1.2.3.4",
            "2606:4700:4700::1111",
        ):
            with self.subTest(address):
                self.assertFalse(self._ip(address))

    def test_non_ip_strings_are_not_private(self):
        for address in ("example.com", "", "999.999.999.999", "300.1.2.3"):
            with self.subTest(address):
                self.assertFalse(self._ip(address))

    def test_host_checks_localhost_and_literals(self):
        _host = lg.LinkGuardian._host_is_private
        self.assertTrue(_host("localhost"))
        self.assertTrue(_host("LOCALHOST"))
        self.assertTrue(_host("192.168.1.1"))
        self.assertFalse(_host("evil.example"))
        # Subdomains of localhost are hostnames, not literals; the resolver
        # guard covers them at the fetch points.
        self.assertFalse(_host("evil.localhost"))
        self.assertFalse(_host("8.8.8.8"))


class ResolvesToPrivateTests(CogTestCase):
    def _with_records(self, records):
        """Restore the real guard and stub the loop's getaddrinfo."""
        del self.cog._resolves_to_private
        loop = mock.MagicMock()
        loop.getaddrinfo = mock.AsyncMock(return_value=records)
        return mock.patch.object(asyncio, "get_running_loop", return_value=loop)

    def test_all_public_records_not_private(self):
        records = [
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (10, 1, 6, "", ("2606:4700:4700::1111", 0, 0, 0)),
        ]
        with self._with_records(records):
            self.assertFalse(
                self.run_async(self.cog._resolves_to_private("good.example"))
            )

    def test_any_private_record_is_private(self):
        records = [
            (2, 1, 6, "", ("93.184.216.34", 0)),
            (2, 1, 6, "", ("169.254.169.254", 0)),
        ]
        with self._with_records(records):
            self.assertTrue(
                self.run_async(self.cog._resolves_to_private("evil.example"))
            )

    def test_resolution_failure_is_not_private(self):
        del self.cog._resolves_to_private
        loop = mock.MagicMock()
        loop.getaddrinfo = mock.AsyncMock(side_effect=socket.gaierror("no answer"))
        with mock.patch.object(asyncio, "get_running_loop", return_value=loop):
            self.assertFalse(
                self.run_async(self.cog._resolves_to_private("broken.example"))
            )


class CheckAddressPrivateBlockTests(CogTestCase):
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

    def _check(self, raw):
        return self.run_async(
            self.cog._check_address(self.guild, self.message, raw, {}, make_cfg())
        )

    def test_private_v4_url_blocks_without_tls_or_vt(self):
        self.assertTrue(self._check("http://192.168.1.1/admin"))
        self.check_tls.assert_not_awaited()
        self.get_vt.assert_not_awaited()
        call = self.bad_link.await_args
        self.assertEqual(call.args[2:6], (1, 0, 1, "192.168.1.1"))
        self.assertEqual(call.args[6], ["SSRF guard"])
        self.assertEqual(call.kwargs["block_reason"], "ssrf")

    def test_loopback_ipv6_url_blocks(self):
        self.assertTrue(self._check("http://[::1]:8080/x"))
        self.assertEqual(self.bad_link.await_args.args[5], "::1")

    def test_localhost_blocks(self):
        self.assertTrue(self._check("http://localhost:3000/debug"))
        self.assertEqual(self.bad_link.await_args.args[5], "localhost")

    def test_link_local_bare_ip_blocks(self):
        self.assertTrue(self._check("169.254.169.254"))
        self.assertEqual(self.bad_link.await_args.args[5], "169.254.169.254")

    def test_private_guard_precedes_allowlist(self):
        self.cog.seen_links["127.0.0.1"] = False  # allowlisted private IP
        self.assertTrue(self._check("http://127.0.0.1/"))
        self.assertEqual(self.bad_link.await_args.kwargs["block_reason"], "ssrf")

    def test_public_ip_is_not_blocked(self):
        self.assertTrue(self._check("https://8.8.8.8/dns-query"))
        self.bad_link.assert_not_awaited()
        self.get_vt.assert_awaited_once()


class CheckLinksNeverFetchesPrivateTests(CogTestCase):
    """End-to-end: expansion runs, yet a private target is never requested."""

    def setUp(self):
        super().setUp()
        self.bad_link = mock.patch.object(
            self.cog, "handle_bad_link", mock.AsyncMock()
        ).start()
        self.addCleanup(mock.patch.stopall)
        self.preload(enabled=True)  # every http(s) link gets expanded

    def test_private_metadata_link_blocked_without_http_request(self):
        self.message.content = "http://169.254.169.254/latest/meta-data/"
        self.run_async(self.cog.check_links(self.message))
        self.assertEqual(self.cog._http.calls, [])
        self.bad_link.assert_awaited_once()
        self.assertEqual(self.bad_link.await_args.kwargs["block_reason"], "ssrf")
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["links_expanded"], 0)


if __name__ == "__main__":
    unittest.main()
