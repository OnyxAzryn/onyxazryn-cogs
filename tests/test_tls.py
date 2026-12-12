"""Tests for TLS certificate validation and error classification."""

from __future__ import annotations

import asyncio
import ssl
import unittest
from unittest import mock

import linkguardian.linkguardian as lg
from linkguardian.constants import (
    X509_V_ERR_CERT_HAS_EXPIRED,
    X509_V_ERR_CERT_NOT_YET_VALID,
    X509_V_ERR_HOSTNAME_MISMATCH,
)
from tests.helpers import CogTestCase


def ssl_error(message: str, code=None) -> ssl.SSLCertVerificationError:
    exc = ssl.SSLCertVerificationError(message)
    if code is not None:
        exc.verify_code = code
    return exc


class ClassifyTlsErrorTests(unittest.TestCase):
    _classify = staticmethod(lg.LinkGuardian._classify_tls_error)

    def test_expired_by_code(self):
        self.assertEqual(
            self._classify(ssl_error("whatever", X509_V_ERR_CERT_HAS_EXPIRED)),
            "certificate expired",
        )

    def test_expired_by_message(self):
        self.assertEqual(self._classify(ssl_error("certificate has expired")), "certificate expired")

    def test_not_yet_valid(self):
        self.assertEqual(
            self._classify(ssl_error("nope", X509_V_ERR_CERT_NOT_YET_VALID)),
            "certificate not yet valid",
        )

    def test_not_yet_valid_by_message(self):
        self.assertEqual(
            self._classify(ssl_error("certificate is not yet valid")),
            "certificate not yet valid",
        )

    def test_hostname_mismatch_by_code(self):
        self.assertEqual(
            self._classify(ssl_error("nope", X509_V_ERR_HOSTNAME_MISMATCH)),
            "certificate hostname mismatch",
        )

    def test_hostname_mismatch_by_message(self):
        self.assertEqual(
            self._classify(ssl_error("Hostname mismatch, certificate is not valid")),
            "certificate hostname mismatch",
        )

    def test_unknown_code_is_untrusted_chain(self):
        self.assertEqual(
            self._classify(ssl_error("unable to get local issuer certificate")),
            "untrusted certificate chain",
        )


class CheckTlsCertificateTests(CogTestCase):
    def test_http_url_skipped(self):
        self.assertIsNone(self.run_async(self.cog._check_tls_certificate("http://example.com")))

    def test_ip_literal_skipped(self):
        self.assertIsNone(self.run_async(self.cog._check_tls_certificate("https://8.8.8.8/x")))

    def test_host_resolving_to_private_is_skipped_without_connecting(self):
        self.cog._resolves_to_private = mock.AsyncMock(return_value=True)
        opener = mock.AsyncMock()
        with mock.patch.object(asyncio, "open_connection", opener):
            result = self.run_async(
                self.cog._check_tls_certificate("https://internal.example/")
            )
        self.assertIsNone(result)
        opener.assert_not_awaited()

    def test_verification_failure_classified(self):
        opener = mock.AsyncMock(side_effect=ssl_error("certificate has expired", 10))
        with mock.patch.object(asyncio, "open_connection", opener):
            result = self.run_async(self.cog._check_tls_certificate("https://bad.example/"))
        self.assertEqual(result, "certificate expired")

    def test_handshake_timeout_is_not_an_issue(self):
        async def fake_wait_for(awaitable, *args, **kwargs):
            # Drain the coroutine produced by open_connection so the mock
            # replacement does not leave it dangling.
            if asyncio.iscoroutine(awaitable):
                awaitable.close()
            raise asyncio.TimeoutError

        opener = mock.AsyncMock()
        with (
            mock.patch.object(asyncio, "open_connection", opener),
            mock.patch.object(asyncio, "wait_for", fake_wait_for),
        ):
            self.assertIsNone(self.run_async(self.cog._check_tls_certificate("https://slow.example/")))

    def test_plain_ssl_error_skipped(self):
        opener = mock.AsyncMock(side_effect=ssl.SSLError("handshake failure"))
        with mock.patch.object(asyncio, "open_connection", opener):
            self.assertIsNone(self.run_async(self.cog._check_tls_certificate("https://no-ssl.example/")))

    def test_os_error_skipped(self):
        opener = mock.AsyncMock(side_effect=OSError("connection refused"))
        with mock.patch.object(asyncio, "open_connection", opener):
            self.assertIsNone(self.run_async(self.cog._check_tls_certificate("https://down.example/")))

    def test_success_closes_connection(self):
        cert = {"notAfter": "Jan  1 00:00:00 2030 GMT"}
        ssl_object = mock.MagicMock()
        ssl_object.version.return_value = "TLSv1.3"
        ssl_object.getpeercert.return_value = cert
        writer = mock.MagicMock()
        writer.get_extra_info.return_value = ssl_object
        writer.wait_closed = mock.AsyncMock()
        opener = mock.AsyncMock(return_value=(mock.MagicMock(), writer))

        with mock.patch.object(asyncio, "open_connection", opener):
            result = self.run_async(self.cog._check_tls_certificate("https://good.example:8443/"))

        self.assertIsNone(result)
        writer.close.assert_called_once_with()
        writer.wait_closed.assert_awaited_once()
        args, kwargs = opener.await_args
        self.assertEqual(args, ("good.example", 8443))
        self.assertEqual(kwargs["server_hostname"], "good.example")

    def test_default_port_is_443(self):
        writer = mock.MagicMock()
        writer.get_extra_info.return_value = None
        writer.wait_closed = mock.AsyncMock()
        opener = mock.AsyncMock(return_value=(mock.MagicMock(), writer))
        with mock.patch.object(asyncio, "open_connection", opener):
            self.run_async(self.cog._check_tls_certificate("https://good.example/"))
        args, _ = opener.await_args
        self.assertEqual(args, ("good.example", 443))


if __name__ == "__main__":
    unittest.main()
