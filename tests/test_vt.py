"""Tests for VirusTotal report fetching and engine categorisation."""

from __future__ import annotations

import asyncio
import unittest
from unittest import mock

import linkguardian.linkguardian as lg
from tests.helpers import CogTestCase, FakeResponse, FakeSession, vt_attributes, vt_payload


class CategorizeEnginesTests(unittest.TestCase):
    _categorize = staticmethod(lg.LinkGuardian._categorize_engines)

    def test_splits_categories_and_counts(self):
        attributes = vt_attributes(malicious=["Avast", "Kaspersky"], suspicious=["McAfee"], clean=7)
        malicious, suspicious, total = self._categorize(attributes)
        self.assertEqual(sorted(malicious), ["Avast", "Kaspersky"])
        self.assertEqual(suspicious, ["McAfee"])
        self.assertEqual(total, 10)

    def test_excluded_analyzers_dropped(self):
        attributes = vt_attributes(malicious=["Quttera", "CRDF", "Real"], clean=1)
        malicious, _, total = self._categorize(attributes)
        self.assertEqual(malicious, ["Real"])
        self.assertEqual(total, 2)

    def test_empty_analysis(self):
        malicious, suspicious, total = self._categorize({})
        self.assertEqual((malicious, suspicious, total), ([], [], 0))


class GetVtAttributesTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.headers = {"x-apikey": "k"}
        self.url = "https://vt.test/whatever"
        # Keep 404 retries instant.
        retry_patcher = mock.patch.object(lg, "VT_SCAN_RETRY_DELAY", 0)
        retry_patcher.start()
        self.addCleanup(retry_patcher.stop)

    def test_ok_returns_attributes(self):
        attributes = vt_attributes(malicious=["Avast"])
        self.cog._http = FakeSession([FakeResponse(200, json_data=vt_payload(attributes))])
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertEqual(result, attributes)

    def test_ok_without_data_key_returns_empty_dict(self):
        self.cog._http = FakeSession([FakeResponse(200, json_data={})])
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertEqual(result, {})

    def test_404_then_200_retries_and_succeeds(self):
        attributes = vt_attributes(url="https://x.test")
        self.cog._http = FakeSession(
            [
                FakeResponse(404, reason="Not Found"),
                FakeResponse(200, json_data=vt_payload(attributes)),
            ]
        )
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertEqual(result, attributes)
        self.assertEqual(len(self.cog._http.calls), 2)

    def test_404_exhausts_attempts_then_none(self):
        self.cog._http = FakeSession(
            [FakeResponse(404, reason="Not Found")] * lg.VT_SCAN_MAX_ATTEMPTS
        )
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertIsNone(result)
        self.assertEqual(len(self.cog._http.calls), lg.VT_SCAN_MAX_ATTEMPTS)

    def test_404_abandons_when_rate_limited(self):
        self.cog._http = FakeSession([FakeResponse(404, reason="Not Found")])
        with mock.patch.object(self.cog, "_rate_limited", return_value=True):
            result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertIsNone(result)
        self.assertEqual(len(self.cog._http.calls), 1)

    def test_error_status_returns_none_without_retry(self):
        self.cog._http = FakeSession([FakeResponse(500, reason="Server Error")])
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertIsNone(result)
        self.assertEqual(len(self.cog._http.calls), 1)

    def test_invalid_json_returns_none(self):
        self.cog._http = FakeSession(
            [FakeResponse(200, json_error=ValueError("no json"))]
        )
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertIsNone(result)

    def test_timeout_returns_none(self):
        self.cog._http = FakeSession([asyncio.TimeoutError()])
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertIsNone(result)
        self.assertEqual(len(self.cog._http.calls), 1)

    def test_client_error_returns_none(self):
        self.cog._http = FakeSession([lg.aiohttp.ClientError("boom")])
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertIsNone(result)
        self.assertEqual(len(self.cog._http.calls), 1)

    def test_request_sends_headers(self):
        self.cog._http = FakeSession([FakeResponse(200, json_data=vt_payload({}))])
        self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        _, kwargs = self.cog._http.calls[0]
        self.assertEqual(kwargs["headers"], self.headers)


if __name__ == "__main__":
    unittest.main()
