"""Tests for redirect-chain expansion (redirect following, denylist hops, cache, failures)."""

from __future__ import annotations

import asyncio
import time
import unittest
from unittest import mock

import aiohttp

from linkguardian.constants import BROWSER_UA, EXPANSION_TIMEOUT, MAX_EXPANSION_HOPS
from tests.helpers import CogTestCase, FakeResponse, FakeSession


class ExpandUrlTests(CogTestCase):
    def test_direct_page_returns_original(self):
        self.cog._http = FakeSession([FakeResponse(200)])
        result = self.run_async(self.cog._expand_url("https://plain.example/page"))
        self.assertEqual(result, "https://plain.example/page")

    def test_follows_redirect_chain(self):
        self.cog._http = FakeSession(
            [
                FakeResponse(301, location="https://b.example/1"),
                FakeResponse(302, location="https://c.example/2"),
                FakeResponse(200),
            ]
        )
        result = self.run_async(self.cog._expand_url("http://bit.ly/abc"))
        self.assertEqual(result, "https://c.example/2")
        self.assertEqual([url for url, _ in self.cog._http.calls], [
            "http://bit.ly/abc",
            "https://b.example/1",
            "https://c.example/2",
        ])

    def test_denylisted_hop_stops_chain_and_is_returned(self):
        # The denylisted hop must be returned as the final URL (so the caller
        # blocks on it) and must never itself be requested.
        self.cog._http = FakeSession(
            [FakeResponse(302, location="https://evil.example/landing")], strict=True
        )
        result = self.run_async(self.cog._expand_url("https://plain-host.example/r"))
        self.assertEqual(result, "https://evil.example/landing")
        self.assertEqual(
            [url for url, _ in self.cog._http.calls], ["https://plain-host.example/r"]
        )

    def test_denylisted_hop_deep_in_chain_stops_expansion(self):
        self.cog._http = FakeSession(
            [
                FakeResponse(302, location="https://b.example/1"),
                FakeResponse(302, location="https://ads.evil.example/2"),
            ],
            strict=True,
        )
        result = self.run_async(self.cog._expand_url("https://plain-host.example/r"))
        self.assertEqual(result, "https://ads.evil.example/2")
        self.assertEqual(
            [url for url, _ in self.cog._http.calls],
            ["https://plain-host.example/r", "https://b.example/1"],
        )

    def test_private_literal_original_is_never_fetched(self):
        self.cog._http = FakeSession([], strict=True)
        result = self.run_async(self.cog._expand_url("http://192.168.1.1/admin"))
        self.assertEqual(result, "http://192.168.1.1/admin")
        self.assertEqual(self.cog._http.calls, [])

    def test_private_ip_hop_stops_before_being_fetched(self):
        # Cloud metadata endpoint as redirect target: returned as the final
        # URL (so the caller blocks on it) but never requested.
        self.cog._http = FakeSession(
            [FakeResponse(302, location="http://169.254.169.254/latest/meta-data/")],
            strict=True,
        )
        result = self.run_async(self.cog._expand_url("https://plain-host.example/r"))
        self.assertEqual(result, "http://169.254.169.254/latest/meta-data/")
        self.assertEqual(
            [url for url, _ in self.cog._http.calls], ["https://plain-host.example/r"]
        )

    def test_localhost_hop_stops_before_being_fetched(self):
        self.cog._http = FakeSession(
            [FakeResponse(302, location="http://localhost:8080/admin")], strict=True
        )
        result = self.run_async(self.cog._expand_url("https://plain-host.example/r"))
        self.assertEqual(result, "http://localhost:8080/admin")
        self.assertEqual(
            [url for url, _ in self.cog._http.calls], ["https://plain-host.example/r"]
        )

    def test_hop_resolving_to_private_stops_before_being_fetched(self):
        # Public names whose records point at internal space: original
        # resolves public (False), the next hop resolves private (True).
        self.cog._resolves_to_private = mock.AsyncMock(side_effect=[False, True])
        self.cog._http = FakeSession(
            [FakeResponse(302, location="https://internal.example/x")], strict=True
        )
        result = self.run_async(self.cog._expand_url("https://plain-host.example/r"))
        self.assertEqual(result, "https://internal.example/x")
        self.assertEqual(
            [url for url, _ in self.cog._http.calls], ["https://plain-host.example/r"]
        )

    def test_allowlisted_hop_does_not_stop_chain(self):
        # A trusted intermediate host must not vouch for its redirect target.
        self.cog._http = FakeSession(
            [
                FakeResponse(302, location="https://github.com/next"),
                FakeResponse(302, location="https://final.example/d"),
                FakeResponse(200),
            ]
        )
        result = self.run_async(self.cog._expand_url("https://plain-host.example/r"))
        self.assertEqual(result, "https://final.example/d")

    def test_relative_location_resolved(self):
        self.cog._http = FakeSession(
            [FakeResponse(302, location="/next?x=1"), FakeResponse(200)]
        )
        result = self.run_async(self.cog._expand_url("http://bit.ly/abc"))
        self.assertEqual(result, "http://bit.ly/next?x=1")

    def test_non_http_scheme_stops_at_current(self):
        self.cog._http = FakeSession([FakeResponse(301, location="ftp://x.example/file")])
        result = self.run_async(self.cog._expand_url("http://bit.ly/abc"))
        self.assertEqual(result, "http://bit.ly/abc")

    def test_redirect_without_location_stops(self):
        self.cog._http = FakeSession([FakeResponse(302)])
        result = self.run_async(self.cog._expand_url("http://bit.ly/abc"))
        self.assertEqual(result, "http://bit.ly/abc")

    def test_stops_at_max_hops(self):
        responses = [
            FakeResponse(302, location=f"https://hop{i}.example/")
            for i in range(MAX_EXPANSION_HOPS)
        ]
        self.cog._http = FakeSession(responses)
        result = self.run_async(self.cog._expand_url("http://bit.ly/abc"))
        self.assertEqual(
            len(self.cog._http.calls), MAX_EXPANSION_HOPS
        )
        self.assertEqual(
            result, f"https://hop{MAX_EXPANSION_HOPS - 1}.example/"
        )

    def test_client_error_returns_original(self):
        self.cog._http = FakeSession([aiohttp.ClientError("boom")])
        result = self.run_async(self.cog._expand_url("http://bit.ly/abc"))
        self.assertEqual(result, "http://bit.ly/abc")

    def test_timeout_returns_original(self):
        self.cog._http = FakeSession([asyncio.TimeoutError()])
        result = self.run_async(self.cog._expand_url("http://bit.ly/abc"))
        self.assertEqual(result, "http://bit.ly/abc")

    def test_result_is_cached(self):
        self.cog._http = FakeSession(
            [FakeResponse(301, location="https://final.example/"), FakeResponse(200)],
            strict=True,
        )
        first = self.run_async(self.cog._expand_url("http://bit.ly/cached"))
        self.assertEqual(first, "https://final.example/")

        # A second lookup must come from cache: the session would assert on use.
        second = self.run_async(self.cog._expand_url("http://bit.ly/cached"))
        self.assertEqual(second, "https://final.example/")

    def test_expired_cache_is_refetched(self):
        url = "http://bit.ly/stale"
        self.cog._expansion_cache[url] = ("https://old.example/", time.monotonic() - 1)
        self.cog._http = FakeSession([FakeResponse(200)])
        result = self.run_async(self.cog._expand_url(url))
        self.assertEqual(len(self.cog._http.calls), 1)
        self.assertEqual(result, url)

    def test_request_options(self):
        self.cog._http = FakeSession([FakeResponse(200)])
        self.run_async(self.cog._expand_url("https://plain.example/page"))
        _, kwargs = self.cog._http.calls[0]
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["headers"]["User-Agent"], BROWSER_UA)
        self.assertEqual(kwargs["timeout"].total, EXPANSION_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
