"""VirusTotal access: per-guild request budget, scan submission/lookup, engine
categorisation and the per-URL verdict cache."""

from __future__ import annotations

import asyncio
import time
from typing import Dict, List, Optional, Tuple

import aiohttp
import discord

from .constants import (
    EXCLUDED_ANALYZERS,
    JSONDict,
    RATE_LIMIT,
    TIME_WINDOW,
    VERDICT_CACHE_MAX,
    VERDICT_TTL,
    VIRUS_TOTAL_API,
    VT_SCAN_MAX_ATTEMPTS,
    VT_SCAN_RETRY_DELAY,
    VT_SCAN_SUBMIT_WAIT,
)
from .logging_setup import log


class VirusTotalMixin:
    """Everything that talks to (or remembers answers from) the VirusTotal API."""

    async def _rate_limited(self, guild: discord.Guild) -> bool:
        """
        Check if the guild is currently over the global VirusTotal request limit.
        A sliding window of ``TIME_WINDOW`` seconds that allows up to
        ``RATE_LIMIT`` calls.
        """
        now = time.time()
        timestamps = self._rate_tracker[guild.id]

        while timestamps and timestamps[0] < now - TIME_WINDOW:
            timestamps.popleft()

        if len(timestamps) < RATE_LIMIT:
            timestamps.append(now)
            await self._debug(guild, f"Current Rate for guild {guild.id}: {len(timestamps)}")
            return False
        return True

    async def _submit_vt_scan(self, url: str, headers: Dict[str, str]) -> bool:
        """Ask VirusTotal to scan ``url``; True when the submission was accepted."""
        started = time.monotonic()
        try:
            async with self._http.post(
                f"{VIRUS_TOTAL_API}/urls",
                data={"url": url},
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                log.debug(
                    "VirusTotal submission response: POST /urls (%s) -> %s %s (%.2fs)",
                    url,
                    resp.status,
                    resp.reason or "",
                    time.monotonic() - started,
                )
                if resp.status in {200, 201}:
                    log.debug("Submitted %s for a fresh VirusTotal scan.", url)
                    return True
                log.error(
                    "VirusTotal scan submission failed with status %s (url=%s)",
                    resp.status,
                    url,
                )
        except asyncio.TimeoutError:
            log.error("VirusTotal scan submission timed out after 10s (url=%s).", url)
        except aiohttp.ClientError as exc:
            log.error(
                "VirusTotal scan submission error (url=%s): %s: %s",
                url,
                type(exc).__name__,
                exc,
            )
        return False

    async def _get_vt_attributes(
        self,
        guild: discord.Guild,
        url: str,
        headers: Dict[str, str],
        submit_url: Optional[str] = None,
    ) -> Optional[JSONDict]:
        """
        Fetch the VirusTotal ``attributes`` object for a URL/IP; ``None`` on failure.

        A 404, or a report whose engines have not run yet, means no verdict
        exists.  It is never re-fetched blindly: when ``submit_url`` is given
        a fresh scan is submitted and the report is re-checked after
        ``VT_SCAN_SUBMIT_WAIT`` seconds; further checks spaced
        ``VT_SCAN_RETRY_DELAY`` apart (up to ``VT_SCAN_MAX_ATTEMPTS`` in
        total) only happen while that submitted scan is still producing
        results.  A lookup with no submission made – an IP, or a rejected
        submission – fails immediately instead of burning the guild's shared
        request budget on retries that cannot yield a report.
        """
        timeout = aiohttp.ClientTimeout(total=10)
        submitted = False
        for attempt in range(1, VT_SCAN_MAX_ATTEMPTS + 1):
            started = time.monotonic()
            try:
                async with self._http.get(url, headers=headers, timeout=timeout) as resp:
                    log.debug(
                        "VirusTotal response: GET %s -> %s %s (%.2fs, attempt %d/%d)",
                        url,
                        resp.status,
                        resp.reason or "",
                        time.monotonic() - started,
                        attempt,
                        VT_SCAN_MAX_ATTEMPTS,
                    )
                    if resp.status == 200:
                        try:
                            data = await resp.json()
                        except (aiohttp.ClientError, ValueError) as exc:
                            log.error(
                                "VirusTotal response was not valid JSON (url=%s): %s", url, exc
                            )
                            return None
                        attributes = data.get("data", {}).get("attributes", {})
                        if not attributes.get("last_analysis_results"):
                            # A freshly submitted scan surfaces as a report
                            # whose engines have not run yet; treat it like a
                            # 404 so a pending scan is never read as clean.
                            if attempt == VT_SCAN_MAX_ATTEMPTS:
                                log.error(
                                    "VirusTotal report for %s still had no analysis "
                                    "results after %s attempts.",
                                    url,
                                    attempt,
                                )
                                return None
                            log.debug(
                                "VirusTotal report for %s exists but its engines have "
                                "not run yet (attempt %d/%d).",
                                url,
                                attempt,
                                VT_SCAN_MAX_ATTEMPTS,
                            )
                        else:
                            log.debug(
                                "VirusTotal report received for %s (attempt %d/%d).",
                                url,
                                attempt,
                                VT_SCAN_MAX_ATTEMPTS,
                            )
                            return attributes
                    elif resp.status != 404 or attempt == VT_SCAN_MAX_ATTEMPTS:
                        log.error(
                            "VirusTotal request failed with status %s "
                            "(url=%s, attempts=%s)",
                            resp.status,
                            url,
                            attempt,
                        )
                        return None
            except asyncio.TimeoutError:
                log.error(
                    "VirusTotal request timed out after 10s (url=%s, attempt %d/%d).",
                    url,
                    attempt,
                    VT_SCAN_MAX_ATTEMPTS,
                )
                return None
            except aiohttp.ClientError as exc:
                log.error(
                    "VirusTotal request error (url=%s, attempt %d/%d): %s: %s",
                    url,
                    attempt,
                    VT_SCAN_MAX_ATTEMPTS,
                    type(exc).__name__,
                    exc,
                )
                return None

            # Not ready.  Only a submission can turn a 404 into a report, so
            # never re-fetch blindly: submit once (URLs only) and check again
            # after the scan has had time to run, or – when this lookup
            # already submitted one – give that in-flight scan another check.
            # Anything else ends here, before burning more of the guild's
            # request budget on retries that cannot yield a report.
            wait = VT_SCAN_RETRY_DELAY
            if not submitted:
                if submit_url is None:
                    log.debug(
                        "Giving up on %s: no scan was submitted, so further "
                        "lookups would only return the same missing report.",
                        url,
                    )
                    return None
                if await self._rate_limited(guild):
                    log.warning(
                        "API rate limit exceeded for guild %s – abandoning VT scan submission.",
                        guild.id,
                    )
                    return None
                if not await self._submit_vt_scan(submit_url, headers):
                    log.debug(
                        "Giving up on %s: the scan submission was rejected, so the "
                        "report will not appear on its own.",
                        url,
                    )
                    return None
                submitted = True
                wait = VT_SCAN_SUBMIT_WAIT
            if await self._rate_limited(guild):
                log.warning(
                    "API rate limit exceeded for guild %s – abandoning VT retry.", guild.id
                )
                return None
            await self._debug(
                guild,
                f"VirusTotal report not ready – re-check {attempt + 1}/"
                f"{VT_SCAN_MAX_ATTEMPTS} in {wait}s",
            )
            await asyncio.sleep(wait)
        return None

    @staticmethod
    def _categorize_engines(attributes: JSONDict) -> Tuple[List[str], List[str], int]:
        """Return malicious/suspicious engine names and the total scanned engine count."""
        analysis = attributes.get("last_analysis_results", {})
        for engine in EXCLUDED_ANALYZERS:
            analysis.pop(engine, None)
        malicious = [name for name, res in analysis.items() if res.get("category") == "malicious"]
        suspicious = [name for name, res in analysis.items() if res.get("category") == "suspicious"]
        return malicious, suspicious, len(analysis)

    def _get_cached_verdict(self, key: str) -> Optional[JSONDict]:
        """Return the cached VirusTotal verdict for ``key``, or ``None``.

        Entries past their TTL are dropped on access so stale verdicts never
        short-circuit a fresh check.
        """
        entry = self._verdict_cache.get(key)
        if entry is None:
            return None
        if entry["expires"] <= time.monotonic():
            del self._verdict_cache[key]
            return None
        return entry

    def _store_cached_verdict(self, key: str, verdict: JSONDict) -> None:
        """Cache a VirusTotal verdict for one URL/IP under a TTL.

        The cache is keyed per URL (never per host) and size-capped: expired
        entries are pruned on overflow first, then the entry expiring soonest,
        so unique-URL floods cannot grow it without bound.
        """
        now = time.monotonic()
        if len(self._verdict_cache) >= VERDICT_CACHE_MAX:
            for stale in [k for k, v in self._verdict_cache.items() if v["expires"] <= now]:
                del self._verdict_cache[stale]
            while len(self._verdict_cache) >= VERDICT_CACHE_MAX:
                oldest = min(self._verdict_cache, key=lambda k: self._verdict_cache[k]["expires"])
                del self._verdict_cache[oldest]
        verdict["expires"] = now + VERDICT_TTL
        self._verdict_cache[key] = verdict
