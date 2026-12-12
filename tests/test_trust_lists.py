"""Tests for address extraction, trust-list lookups and shortener detection."""

from __future__ import annotations

import types
import unittest

import linkguardian.linkguardian as lg
from tests.helpers import CogTestCase, make_message, make_snapshot


class ExtractAddressesTests(unittest.TestCase):
    _extract = staticmethod(lg.LinkGuardian._extract_addresses)

    def test_finds_urls(self):
        found = self._extract("check https://a.example/x and http://b.example")
        self.assertEqual(found, {"https://a.example/x", "http://b.example"})

    def test_finds_ipv4(self):
        self.assertEqual(self._extract("ping 8.8.8.8 now"), {"8.8.8.8"})

    def test_finds_ipv6(self):
        addr = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        self.assertEqual(self._extract(f"reach me at {addr}"), {addr})

    def test_deduplicates(self):
        found = self._extract("https://a.example https://a.example")
        self.assertEqual(found, {"https://a.example"})

    def test_case_insensitive_urls(self):
        self.assertIn("HTTPS://A.EXAMPLE/PATH", self._extract("go HTTPS://A.EXAMPLE/PATH"))

    def test_plain_text_has_no_addresses(self):
        self.assertEqual(self._extract("hello there, no links"), set())

    def test_mixed_content(self):
        found = self._extract("http://x.example and 1.2.3.4 together")
        self.assertEqual(found, {"http://x.example", "1.2.3.4"})


class ExtractForwardedAddressesTests(CogTestCase):
    def test_reads_snapshot_text(self):
        message = make_message(
            self.guild,
            self.member,
            content="",
            snapshots=[make_snapshot("forwarded: http://evil.example/payload")],
        )
        self.assertEqual(
            self.cog._extract_forwarded_addresses(message), {"http://evil.example/payload"}
        )

    def test_no_snapshot_attribute(self):
        message = types.SimpleNamespace(content="text")  # pre-2.4 / non-forward message
        self.assertEqual(self.cog._extract_forwarded_addresses(message), set())

    def test_snapshots_without_content_ignored(self):
        message = make_message(
            self.guild,
            self.member,
            snapshots=[make_snapshot(""), types.SimpleNamespace()],
        )
        self.assertEqual(self.cog._extract_forwarded_addresses(message), set())

    def test_merges_multiple_snapshots(self):
        message = make_message(
            self.guild,
            self.member,
            snapshots=[make_snapshot("http://a.example"), make_snapshot("http://b.example")],
        )
        self.assertEqual(
            self.cog._extract_forwarded_addresses(message),
            {"http://a.example", "http://b.example"},
        )


class HostOfTests(unittest.TestCase):
    _host_of = staticmethod(lg.LinkGuardian._host_of)

    def test_url_to_host(self):
        self.assertEqual(self._host_of("HTTPS://WWW.Example.COM/Path?q=1"), "www.example.com")

    def test_bare_ip_passthrough(self):
        self.assertEqual(self._host_of("8.8.8.8"), "8.8.8.8")

    def test_non_url_passthrough(self):
        self.assertEqual(self._host_of("just text"), "just text")


class LookupTrustListTests(CogTestCase):
    def test_blocked_domain_exact(self):
        self.assertEqual(self.cog._lookup_trust_list("evil.example"), ("evil.example", True))

    def test_trusted_domain_wildcard_matches_subdomain(self):
        self.assertEqual(self.cog._lookup_trust_list("www.example.com"), ("example.com", False))

    def test_most_specific_entry_wins(self):
        # "example.com" is trusted but "sub.example.com" is denylisted.
        self.assertEqual(
            self.cog._lookup_trust_list("deep.sub.example.com"), ("sub.example.com", True)
        )
        self.assertEqual(self.cog._lookup_trust_list("other.example.com"), ("example.com", False))

    def test_case_insensitive(self):
        self.assertEqual(self.cog._lookup_trust_list("WWW.EXAMPLE.COM"), ("example.com", False))

    def test_blocked_ip_exact_match(self):
        self.assertEqual(self.cog._lookup_trust_list("1.2.3.4"), ("1.2.3.4", True))

    def test_trusted_ip_exact_match(self):
        self.assertEqual(self.cog._lookup_trust_list("5.6.7.8"), ("5.6.7.8", False))

    def test_unknown_ip_returns_none(self):
        self.assertIsNone(self.cog._lookup_trust_list("9.9.9.9"))

    def test_unknown_domain_returns_none(self):
        self.assertIsNone(self.cog._lookup_trust_list("random.example.org"))

    def test_substring_does_not_match_entry(self):
        self.assertIsNone(self.cog._lookup_trust_list("notexample.com"))

    def test_entry_as_prefix_of_larger_host_does_not_match(self):
        # An allowlisted entry must not vouch for hosts merely ending in it.
        self.assertIsNone(self.cog._lookup_trust_list("example.com.evil.org"))


class ShortenerTests(CogTestCase):
    def test_exact_shortener(self):
        self.assertTrue(self.cog._is_shortener("bit.ly"))

    def test_subdomain_of_shortener(self):
        self.assertTrue(self.cog._is_shortener("m.bit.ly"))

    def test_non_shortener(self):
        self.assertFalse(self.cog._is_shortener("example.com"))

    def test_shortener_name_as_subdomain_label(self):
        self.assertFalse(self.cog._is_shortener("bit.ly.evil.example"))

    def test_case_insensitive(self):
        self.assertTrue(self.cog._is_shortener("BIT.LY"))


class UnknownSeenHostsTests(CogTestCase):
    def test_filters_and_sorts(self):
        link_hits = {
            "example.com": {"count": 9, "last_seen": 3},  # trusted
            "1.2.3.4": {"count": 8, "last_seen": 4},  # blocked
            "bit.ly": {"count": 7, "last_seen": 5},  # shortener
            "random.example.org": {"count": 3, "last_seen": 2},
            "foo.example.io": {"count": 6, "last_seen": 1},
        }
        unknown = self.cog._unknown_seen_hosts(link_hits)
        self.assertEqual([host for host, _ in unknown], ["foo.example.io", "random.example.org"])

    def test_non_dict_entry_coerced(self):
        unknown = self.cog._unknown_seen_hosts({"odd.example": "not-a-dict"})
        self.assertEqual(unknown, [("odd.example", {})])

    def test_all_known_gives_empty(self):
        self.assertEqual(self.cog._unknown_seen_hosts({"example.com": {"count": 1}}), [])


if __name__ == "__main__":
    unittest.main()
