"""Tests for shortened-URL expansion (redirect following, cache, failures)."""

from __future__ import annotations

import asyncio
import time
import unittest
import linkguardian.linkguardian as lg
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
            for i in range(lg.MAX_EXPANSION_HOPS)
        ]
        self.cog._http = FakeSession(responses)
        result = self.run_async(self.cog._expand_url("http://bit.ly/abc"))
        self.assertEqual(
            len(self.cog._http.calls), lg.MAX_EXPANSION_HOPS
        )
        self.assertEqual(
            result, f"https://hop{lg.MAX_EXPANSION_HOPS - 1}.example/"
        )

    def test_client_error_returns_original(self):
        self.cog._http = FakeSession([lg.aiohttp.ClientError("boom")])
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
        self.assertEqual(kwargs["headers"]["User-Agent"], lg.BROWSER_UA)
        self.assertEqual(kwargs["timeout"].total, lg.EXPANSION_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
