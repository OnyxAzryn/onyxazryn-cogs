"""Address extraction, host normalisation, redirect expansion and trust-list lookup."""

from __future__ import annotations

import asyncio
import time
import urllib.parse
from typing import Optional, Tuple

import aiohttp
import discord

from .constants import (
    BROWSER_UA,
    EXPANSION_TIMEOUT,
    EXPANSION_TTL,
    IP_REGEX,
    MAX_EXPANSION_HOPS,
    REDIRECT_STATUSES,
    UNIFIED_REGEX,
)
from .logging_setup import log


class UrlToolsMixin:
    """URL/host text tools shared by the scan pipeline and the commands."""

    @staticmethod
    def _extract_addresses(content: str) -> set[str]:
        """Pull URLs, IPv4 and IPv6 addresses from a message string (deduplicated)."""
        return set(UNIFIED_REGEX.findall(content))

    def _extract_forwarded_addresses(self, message: discord.Message) -> set[str]:
        """
        Pull addresses from the text carried by forwarded message snapshots.

        When a message is forwarded, the forwarded text lives in
        ``message.message_snapshots`` instead of ``message.content``, so the
        regular content scan misses it.  Only the direct snapshot's own text
        is read; Discord does not nest a forward-of-a-forward's text in the
        API payload.  The attribute only exists on forwards (and on
        discord.py 2.4+), hence the defensive ``getattr``.
        """
        snapshots = getattr(message, "message_snapshots", None) or []
        text = "\n".join(snap.content for snap in snapshots if getattr(snap, "content", ""))
        if not text:
            return set()
        return self._extract_addresses(text)

    @staticmethod
    def _host_of(address: str) -> str:
        """Normalise a URL/IP string down to the lowercased host used as stats key."""
        return (urllib.parse.urlparse(address).hostname or address).lower()

    def _lookup_trust_list(self, host: str) -> Optional[Tuple[str, bool]]:
        """
        Look up ``host`` in the trust lists.

        IPs are matched exactly.  Domains match as wildcards: an entry also
        covers any subdomain beneath it, with the most specific entry winning.
        Returns ``(matched_entry, is_blocked)`` or ``None`` when unknown.
        """
        if IP_REGEX.fullmatch(host):
            verdict = self.seen_links.get(host)
            return (host, verdict) if verdict is not None else None

        labels = host.lower().split(".")
        for i in range(len(labels)):
            entry = ".".join(labels[i:])
            verdict = self.seen_links.get(entry)
            if verdict is not None:
                return entry, verdict
        return None

    async def _expand_url(self, url: str) -> str:
        """
        Follow redirects manually and return the final URL.

        Returns ``url`` itself when expansion fails at any point, so callers
        can still check the original address.  Results are cached per URL.
        Every redirect target is checked against the denylist: when a hop
        matches, expansion stops and returns that hop, so the caller's own
        trust-list check blocks the chain without ever fetching the blocked
        address – a denylisted host cannot hide mid-chain behind clean ends.
        A host that is a non-global IP literal, ``localhost`` or resolves to
        a non-global address likewise stops the chain and is returned
        un-fetched, so the cog never connects into private networks.
        """
        cached = self._expansion_cache.get(url)
        if cached is not None and cached[1] > time.monotonic():
            log.debug("Expansion cache hit: %s -> %s", url, cached[0])
            return cached[0]

        current = url
        for hop in range(1, MAX_EXPANSION_HOPS + 1):
            current_host = urllib.parse.urlparse(current).hostname
            if current_host and (
                self._host_is_private(current_host)
                or await self._resolves_to_private(current_host)
            ):
                log.debug(
                    "Expansion stopped at %s: host %s targets a private address.",
                    current,
                    current_host,
                )
                break
            started = time.monotonic()
            try:
                async with self._http.get(
                    current,
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=EXPANSION_TIMEOUT),
                    headers={"User-Agent": BROWSER_UA},
                ) as resp:
                    location = resp.headers.get("Location")
                    log.debug(
                        "Expansion request: GET %s -> %s %s (%.2fs, hop %d/%d)%s",
                        current,
                        resp.status,
                        resp.reason or "",
                        time.monotonic() - started,
                        hop,
                        MAX_EXPANSION_HOPS,
                        f", Location: {location}" if location else "",
                    )
                    if resp.status not in REDIRECT_STATUSES or not location:
                        break
                    # ``urljoin`` also resolves relative ``Location`` values.
                    candidate = urllib.parse.urljoin(current, location)
                    target = urllib.parse.urlparse(candidate)
                    if target.scheme not in {"http", "https"}:
                        log.debug(
                            "Expansion stopped at %s: redirect target %s is not http(s).",
                            current,
                            candidate,
                        )
                        break
                    hop_verdict = self._lookup_trust_list(target.hostname or candidate)
                    if hop_verdict is not None and hop_verdict[1]:
                        log.debug(
                            "Expansion stopped at %s: redirect target %s matches "
                            "denylisted %s.",
                            current,
                            candidate,
                            hop_verdict[0],
                        )
                        current = candidate
                        break
                    current = candidate
            except asyncio.TimeoutError:
                log.debug(
                    "Expansion request timed out after %ss for %s (hop %d/%d).",
                    EXPANSION_TIMEOUT,
                    current,
                    hop,
                    MAX_EXPANSION_HOPS,
                )
                break
            except aiohttp.ClientError as exc:
                log.debug(
                    "Expansion request failed for %s (hop %d/%d): %s: %s",
                    current,
                    hop,
                    MAX_EXPANSION_HOPS,
                    type(exc).__name__,
                    exc,
                )
                break

        self._expansion_cache[url] = (current, time.monotonic() + EXPANSION_TTL)
        log.debug("Expansion resolved %s -> %s", url, current)
        return current
