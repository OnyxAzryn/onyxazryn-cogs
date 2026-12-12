"""Tests for VirusTotal report fetching and engine categorisation."""

from __future__ import annotations

import asyncio
import unittest
from unittest import mock

import aiohttp

import linkguardian.linkguardian as lg
import linkguardian.virustotal as lg_vt
from linkguardian.constants import VIRUS_TOTAL_API, VT_SCAN_MAX_ATTEMPTS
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
        self.submit_url = "https://cold.test/page"
        # Keep 404/submit waits instant.  These constants live in the
        # ``virustotal`` module where ``_get_vt_attributes`` reads them.
        retry_patcher = mock.patch.object(lg_vt, "VT_SCAN_RETRY_DELAY", 0)
        submit_patcher = mock.patch.object(lg_vt, "VT_SCAN_SUBMIT_WAIT", 0)
        retry_patcher.start()
        submit_patcher.start()
        self.addCleanup(retry_patcher.stop)
        self.addCleanup(submit_patcher.stop)

    def test_ok_returns_attributes(self):
        attributes = vt_attributes(malicious=["Avast"])
        self.cog._http = FakeSession([FakeResponse(200, json_data=vt_payload(attributes))])
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertEqual(result, attributes)

    def test_404_without_submission_gives_up_after_one_request(self):
        # Without a submission the report cannot appear; re-fetching would
        # only burn the guild's budget, so the lookup ends at the first 404.
        self.cog._http = FakeSession(
            [
                FakeResponse(404, reason="Not Found"),
                FakeResponse(200, json_data=vt_payload(vt_attributes(malicious=["Avast"]))),
            ]
        )
        result = self.run_async(self.cog._get_vt_attributes(self.guild, self.url, self.headers))
        self.assertIsNone(result)
        self.assertEqual(len(self.cog._http.calls), 1)

    def test_404_submits_scan_then_fetches_report(self):
        attributes = vt_attributes(malicious=["Avast"], url=self.submit_url)
        self.cog._http = FakeSession(
            [
                FakeResponse(404, reason="Not Found"),
                FakeResponse(200, json_data={"data": {"id": "analysis-1"}}),
                FakeResponse(200, json_data=vt_payload(attributes)),
            ]
        )
        result = self.run_async(
            self.cog._get_vt_attributes(
                self.guild, self.url, self.headers, submit_url=self.submit_url
            )
        )
        self.assertEqual(result, attributes)
        urls = [url for url, _ in self.cog._http.calls]
        self.assertEqual(urls[1], f"{VIRUS_TOTAL_API}/urls")
        post_kwargs = self.cog._http.calls[1][1]
        self.assertEqual(post_kwargs["data"], {"url": self.submit_url})
        self.assertEqual(post_kwargs["headers"], self.headers)

    def test_rejected_submission_ends_lookup(self):
        # A submission VT refuses means no scan is in flight, so no further
        # report checks are made.
        self.cog._http = FakeSession(
            [FakeResponse(404, reason="Not Found"), FakeResponse(400, reason="Bad Request")]
        )
        result = self.run_async(
            self.cog._get_vt_attributes(
                self.guild, self.url, self.headers, submit_url=self.submit_url
            )
        )
        self.assertIsNone(result)
        self.assertEqual(len(self.cog._http.calls), 2)

    def test_pending_engines_are_rechecked_after_submission(self):
        attributes = vt_attributes(malicious=["Avast"], url=self.submit_url)
        self.cog._http = FakeSession(
            [
                FakeResponse(404, reason="Not Found"),
                FakeResponse(200, json_data={"data": {"id": "analysis-1"}}),
                FakeResponse(200, json_data=vt_payload(vt_attributes())),
                FakeResponse(200, json_data=vt_payload(attributes)),
            ]
        )
        result = self.run_async(
            self.cog._get_vt_attributes(
                self.guild, self.url, self.headers, submit_url=self.submit_url
            )
        )
        self.assertEqual(result, attributes)
        # One submission plus the (bounded) report checks.
        self.assertEqual(len(self.cog._http.calls), VT_SCAN_MAX_ATTEMPTS + 1)

    def test_engines_never_populate_exhausts_checks(self):
        self.cog._http = FakeSession(
            [FakeResponse(404, reason="Not Found"), FakeResponse(200, json_data={"data": {}})]
            + [FakeResponse(200, json_data=vt_payload(vt_attributes()))]
            * (VT_SCAN_MAX_ATTEMPTS - 1)
        )
        result = self.run_async(
            self.cog._get_vt_attributes(
                self.guild, self.url, self.headers, submit_url=self.submit_url
            )
        )
        self.assertIsNone(result)
        self.assertEqual(len(self.cog._http.calls), VT_SCAN_MAX_ATTEMPTS + 1)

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
        self.cog._http = FakeSession([aiohttp.ClientError("boom")])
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
