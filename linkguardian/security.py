"""SSRF guards and TLS certificate validation.

These helpers protect the two places the cog connects out (redirect
expansion and the TLS handshake) from ever reaching into private address
space, and turn a failed TLS handshake into a human-readable label.
"""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
import urllib.parse
from typing import Optional

from .constants import (
    IP_REGEX,
    TLS_CHECK_TIMEOUT,
    X509_V_ERR_CERT_HAS_EXPIRED,
    X509_V_ERR_CERT_NOT_YET_VALID,
    X509_V_ERR_HOSTNAME_MISMATCH,
)
from .logging_setup import log


class SecurityMixin:
    """Private-address detection and TLS checks shared across the pipeline."""

    @staticmethod
    def _ip_is_private(address: str) -> bool:
        """True if an IP string lies in non-global (unusable) address space.

        Covers private, loopback, link-local (cloud metadata lives in
        ``169.254.0.0/16``), reserved, multicast and unspecified ranges,
        including IPv4-mapped IPv6 literals.  Non-IP strings return ``False``.
        """
        try:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError:
            return False
        ip = getattr(ip, "ipv4_mapped", None) or ip
        # The explicit flags cover private/loopback/link-local/reserved/
        # multicast/unspecified space; ``not is_global`` additionally covers
        # shared-address space such as CGNAT (100.64.0.0/10), which some
        # Python versions classify as neither private nor reserved.
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
            or not ip.is_global
        )

    @classmethod
    def _host_is_private(cls, host: str) -> bool:
        """True when ``host`` is a non-global IP literal or ``localhost``."""
        return host.lower() == "localhost" or cls._ip_is_private(host)

    async def _resolves_to_private(self, host: str) -> bool:
        """True when DNS resolves ``host`` to any non-global address.

        Guards the two places the cog connects out (redirect expansion and
        the TLS handshake) against hostnames that point at internal
        infrastructure, e.g. a public domain whose A record is
        ``169.254.169.254``.  A failed lookup returns ``False`` – the request
        that follows will fail on its own.
        """
        try:
            records = await asyncio.get_running_loop().getaddrinfo(host, None)
        except (OSError, UnicodeError):
            return False
        return any(self._ip_is_private(record[4][0]) for record in records)

    @staticmethod
    def _classify_tls_error(exc: ssl.SSLCertVerificationError) -> str:
        """Map an OpenSSL verification error onto a short human-readable label."""
        code = getattr(exc, "verify_code", None)
        message = (getattr(exc, "verify_message", "") or str(exc)).lower()

        if code == X509_V_ERR_CERT_HAS_EXPIRED or "expired" in message:
            return "certificate expired"
        if code == X509_V_ERR_CERT_NOT_YET_VALID or "not yet valid" in message:
            return "certificate not yet valid"
        if code == X509_V_ERR_HOSTNAME_MISMATCH or "hostname mismatch" in message:
            return "certificate hostname mismatch"
        return "untrusted certificate chain"

    async def _check_tls_certificate(self, url: str) -> Optional[str]:
        """
        Validate the TLS certificate presented by an ``https`` URL's host.

        Performs a handshake with full verification (trusted chain, validity
        dates and hostname/SNI match) and returns a short label describing the
        first problem found, or ``None`` when the certificate is fine.
        Non-HTTPS URLs, bare IP literals and hosts that simply cannot be
        reached return ``None`` so unreachable servers are never punished for
        connectivity problems.  Hosts that resolve to non-global addresses
        also return ``None`` – the handshake must never connect into a
        private network.
        """
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        if parsed.scheme != "https" or not host or IP_REGEX.fullmatch(host):
            return None

        if await self._resolves_to_private(host):
            log.debug(
                "TLS check skipped for %s:%s – host resolves to a private address.",
                host,
                parsed.port or 443,
            )
            return None

        port = parsed.port or 443
        context = ssl.create_default_context()
        log.debug("TLS handshake: %s:%s", host, port)
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=context, server_hostname=host),
                timeout=TLS_CHECK_TIMEOUT,
            )
        except ssl.SSLCertVerificationError as exc:
            log.debug("TLS validation failed for %s:%s: %s", host, port, exc)
            return self._classify_tls_error(exc)
        except asyncio.TimeoutError:
            log.debug(
                "TLS check skipped for %s:%s – handshake timed out after %ss.",
                host,
                port,
                TLS_CHECK_TIMEOUT,
            )
            return None
        except (ssl.SSLError, OSError) as exc:
            log.debug(
                "TLS check skipped for %s:%s – no usable TLS endpoint (%s: %s).",
                host,
                port,
                type(exc).__name__,
                exc,
            )
            return None

        try:
            ssl_object = writer.get_extra_info("ssl_object")
            cert = ssl_object.getpeercert() if ssl_object else None
            log.debug(
                "TLS validated for %s%s",
                host,
                f" (protocol {ssl_object.version()}, expires {cert['notAfter']})" if cert else "",
            )
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ssl.SSLError, OSError):
                pass
        return None
