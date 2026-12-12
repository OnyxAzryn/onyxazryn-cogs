"""LinkGuardian – check links for malicious content using VirusTotal and an
allow/deny list.

The cog is assembled here from one-mixin-per-concern modules:

- ``logging_setup``  – shared logger and action correlation IDs
- ``url_tools``      – address extraction, expansion, trust-list lookup
- ``blocklists``     – periodic refresh of the upstream denylists
- ``security``       – SSRF guards and TLS certificate checks
- ``stats``          – scan counters and per-guild link-hit tracking
- ``virustotal``     – request budget, API access and verdict caching
- ``reporting``      – report embeds, modlog, DMs and punishments
- ``commands_config`` / ``commands_stats`` – the ``[p]linkguardian`` commands

This module keeps the cog lifecycle (config registration, startup/shutdown)
and the core message-scanning pipeline.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import urllib.parse
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Dict, Optional, Tuple

import aiohttp
import discord
from redbot.core import Config, commands

from .blocklists import BlocklistsMixin
from .commands_config import ConfigCommandsMixin
from .commands_stats import StatsCommandsMixin
from .constants import (
    BLOCKLIST_REFRESH_INTERVAL,
    IDENTIFIER,
    IP_REGEX,
    JSONDict,
    VIRUS_TOTAL_API,
)
from .logging_setup import _begin_action, log
from .reporting import ReportingMixin
from .security import SecurityMixin
from .stats import StatsMixin
from .url_tools import UrlToolsMixin
from .virustotal import VirusTotalMixin


class LinkGuardian(
    ConfigCommandsMixin,
    StatsCommandsMixin,
    ReportingMixin,
    VirusTotalMixin,
    StatsMixin,
    SecurityMixin,
    UrlToolsMixin,
    BlocklistsMixin,
    commands.Cog,
):
    """
    Check links for malicious content using VirusTotal and an allow/deny list.

    All public commands and configuration options are preserved from the
    original implementation.
    """

    def __init__(self, bot: commands.Bot):
        self.bot = bot

        self.config: Config = Config.get_conf(
            self, identifier=IDENTIFIER, force_registration=True
        )
        self.config.register_guild(
            enabled=False,
            excluded_roles=[],
            report_channel=None,
            punishment_action="Warn",
            punishment_role=None,
            punishment_channel=None,
            threshold=1,
            debug=False,
            dmuser=True,
            modlog_channel=None,
            tls_checks=True,
            track_links=True,
            scan_forwards=True,
            # Aggregate scan counters for the ``stats`` command, JSON-encoded
            # as a string because a dict default would register a Group.
            # Shape is documented in ``_default_scan_stats()``.
            scan_stats="",
        )
        # Global (not per-guild) settings: the denylists apply to every guild,
        # so they live at the Config root.  ``blocklists_meta`` is JSON-encoded
        # per-source refresh bookkeeping (etag, last fetch, entry counts) –
        # a dict default would register a Group, like ``scan_stats`` above.
        self.config.register_global(
            blocklist_refresh_interval=BLOCKLIST_REFRESH_INTERVAL,
            blocklists_meta="",
        )
        # Per-guild host hit maps (host -> {"count": int, "last_seen": unix
        # ts, "flagged": bool}).  One document per guild, kept in sync through
        # the in-memory flush buffer in ``_hits_pending`` – see
        # ``_record_links`` / ``_flush_link_hits``.
        self.config.init_custom("link_hits", 1)

        # Runtime state
        self._started_at = datetime.now(UTC)
        self._rate_tracker: defaultdict[int, deque[float]] = defaultdict(deque)
        self._http: aiohttp.ClientSession = aiohttp.ClientSession()
        # original URL -> (final URL after redirect chain, expiry)
        self._expansion_cache: Dict[str, Tuple[str, float]] = {}
        # normalized URL or IP -> last VirusTotal verdict, shaped
        # {"malicious": int, "suspicious": int, "total": int,
        #  "malicious_engines": List[str], "suspicious_engines": List[str],
        #  "expires": float}.  Keyed per URL with a TTL – never per host – so
        # one clean scan cannot vouch for other paths on the same host.  The
        # raw engine counts are cached, not a verdict bool, because the
        # block threshold is per-guild policy applied at lookup time.
        self._verdict_cache: Dict[str, JSONDict] = {}
        # guild id -> host -> pending delta ({"count": int, "last_seen": ts,
        # "flagged": bool}).  Message scans only touch this in-memory buffer;
        # ``_hits_flush_loop`` writes it out once per guild per interval so a
        # busy guild costs a single storage write per flush instead of one per
        # message.  Reads merge the buffer in, so views stay current.
        self._hits_pending: Dict[int, JSONDict] = {}
        self._hits_buffer_lock = asyncio.Lock()
        self._hits_flush_task: Optional[asyncio.Task] = None

        # Blocklist refresh state: the lock serialises scheduled and manual
        # refreshes; the loop task is started in ``cog_load``.
        self._blocklist_lock = asyncio.Lock()
        self._blocklist_refresh_task: Optional[asyncio.Task] = None

        # domain -> True (blocked) / False (trusted); blocked wins on conflicts.
        # Domains act as wildcards: an entry also covers every subdomain below it.
        # Trusted comes from the bundled JSON; blocked from the cached upstream
        # snapshots in the cog data directory (see the ``blocklists`` mixin).
        trusted, blocked, counts = self._read_trust_lists_sync()
        self._rebuild_seen_links(trusted, blocked, counts)

        log.info("Loaded %d trusted domains and %d blocked domains!", len(trusted), len(blocked))

        log.info("LinkGuardian Cog has loaded.")

    async def cog_load(self) -> None:
        """Start the link-hit flush and blocklist refresh loops."""
        self._hits_flush_task = asyncio.create_task(self._hits_flush_loop())
        # The loop refreshes whatever is stale (everything, on a first run)
        # immediately in the background, so loading the cog never waits on a
        # multi-megabyte download and scans run against the current lists.
        self._blocklist_refresh_task = asyncio.create_task(self._blocklist_refresh_loop())

    async def cog_unload(self) -> None:
        """Stop the background loops, persist buffered hits and close the HTTP session."""
        log.info("LinkGuardian Cog is unloading – closing HTTP session.")
        for attr in ("_hits_flush_task", "_blocklist_refresh_task"):
            task = getattr(self, attr)
            setattr(self, attr, None)
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        try:
            await self._flush_all_pending_hits()
        except Exception:
            log.exception("Failed to persist buffered link hits on unload.")
        await self._http.close()

    async def _debug(self, guild: discord.Guild, message: str) -> None:
        """Log a debug message only when the guild has ``debug`` enabled."""
        if await self.config.guild(guild).debug():
            log.debug(message)

    # ----------------------------------------------------------------
    #  Core link-checking logic
    # ----------------------------------------------------------------
    async def check_links(self, message: discord.Message) -> None:
        """Entry point – scans a message for URLs / IPs and reacts if needed."""
        _begin_action()
        # Ignore DMs, bots and disabled guilds.
        if not message.guild or message.author.bot:
            return

        guild = message.guild
        cfg = await self.config.guild(guild).all()
        if not cfg["enabled"]:
            return

        api_key = (await self.bot.get_shared_api_tokens("virustotal")).get("api_key")
        if not api_key:
            log.error("VirusTotal API key missing – aborting link scan.")
            return

        addresses = self._extract_addresses(message.content)

        # Forwards carry their text in message snapshots, invisible to a plain
        # content scan, so merge those addresses in as well.  ``forward_only``
        # keeps track of which findings came exclusively from the forwarded
        # text so reports can note the delivery vector.
        forwarded: set[str] = set()
        if cfg["scan_forwards"]:
            forwarded = self._extract_forwarded_addresses(message)
        else:
            log.debug("Forward scanning disabled for guild %s.", guild.id)
        forward_only = forwarded - addresses
        addresses |= forwarded

        if not addresses:
            return
        await self._debug(
            guild,
            f"Scanning message {message.id} from {message.author} "
            f"({getattr(message.channel, 'name', message.channel)}) in guild {guild.id}: "
            f"addresses={addresses}"
            + (f", forwarded_addresses={forward_only}" if forward_only else ""),
        )

        if cfg["track_links"]:
            await self._record_links(guild, addresses)
        else:
            log.debug("Link tracking disabled for guild %s – skipping stats.", guild.id)

        headers = {"x-apikey": api_key}
        for raw in addresses:
            via_forward = raw in forward_only
            parsed = urllib.parse.urlparse(raw)
            host = parsed.hostname or raw

            # A denylisted host blocks before anything is fetched.  With
            # expansion running for every link this is no longer just an
            # optimization: the bot must never request a denylisted host,
            # and a clean redirect target must not be able to hide a
            # denylisted original from the post-expansion check below.
            known = self._lookup_trust_list(host)
            if known is not None and known[1]:
                log.info("%s matches denylisted %s, blocking...", host, known[0])
                await self.handle_bad_link(
                    guild,
                    message,
                    1,
                    0,
                    1,
                    host,
                    ["Denylist"],
                    [],
                    forwarded=via_forward,
                    block_reason="denylist",
                )
                continue

            # Follow the redirect chain of every link: an open redirect on any
            # legitimate host hides its destination just as well as a known
            # shortener would, and no host may vouch for whatever it redirects
            # to.  Bare IPs (schemeless regex matches) have nothing to expand.
            if parsed.scheme in {"http", "https"}:
                expanded = await self._expand_url(raw)
                if expanded != raw:
                    await self._debug(guild, f"Expanded {raw} -> {expanded}")
                    raw = expanded
                    if cfg["track_links"]:
                        await self._bump_stats(guild, {"links_expanded": 1})

            if not await self._check_address(
                guild, message, raw, headers, cfg, forwarded=via_forward
            ):
                log.info(
                    "VirusTotal request budget exhausted for guild %s – "
                    "skipping remaining addresses in message %s.",
                    guild.id,
                    message.id,
                )
                return

    async def _check_address(
        self,
        guild: discord.Guild,
        message: discord.Message,
        raw: str,
        headers: Dict[str, str],
        cfg: JSONDict,
        forwarded: bool = False,
    ) -> bool:
        """
        Run trust-list and VirusTotal checks for a single URL or IP.

        A repeat of an address already scanned within ``VERDICT_TTL`` is
        answered from the per-URL verdict cache; the cache is never keyed per
        host, so a clean URL cannot vouch for its neighbours.

        ``forwarded`` marks the address as arriving only through a forwarded
        message snapshot, which is noted on any resulting report.

        Returns ``False`` when the guild's VirusTotal request budget is
        exhausted and no further addresses should be checked.
        """
        await self._debug(guild, f"Checking address: {raw}")
        host = urllib.parse.urlparse(raw).hostname or raw

        # Non-global addresses (private, loopback, link-local …) are blocked
        # immediately, before every other check: they must never be fetched,
        # TLS-handshaked or sent to VirusTotal, no matter whether the address
        # was posted directly or surfaced as an expansion result.
        if self._host_is_private(host):
            log.info("%s is a private/non-global address, blocking...", host)
            await self.handle_bad_link(
                guild,
                message,
                1,
                0,
                1,
                host,
                ["SSRF guard"],
                [],
                forwarded=forwarded,
                block_reason="ssrf",
            )
            return True

        # Allow/deny list hit – no API request needed.
        known = self._lookup_trust_list(host)
        if known is not None:
            matched_entry, is_blocked = known
            if is_blocked:
                log.info("%s matches denylisted %s, blocking...", host, matched_entry)
                await self.handle_bad_link(
                    guild,
                    message,
                    1,
                    0,
                    1,
                    host,
                    ["Denylist"],
                    [],
                    forwarded=forwarded,
                    block_reason="denylist",
                )
            else:
                log.info("%s matches allowlisted %s, allowing...", host, matched_entry)
            return True

        # Per-URL verdict cache – consulted after the trust lists so admin
        # entries always win.  Keyed per URL, not per host: a clean scan of
        # one path must never vouch for a different URL on the same host.
        if IP_REGEX.fullmatch(host):
            scan_type = "ip"
            cache_key = host
        else:
            scan_type = "url"
            # VirusTotal normalizes URLs by dropping the fragment before
            # computing the object ID, so key the cache the same way.
            cache_key = urllib.parse.urldefrag(raw)[0]
            log.debug("Normalized URL for VirusTotal lookup: %s", cache_key)

        cached = self._get_cached_verdict(cache_key)
        if cached is not None:
            malicious, suspicious = cached["malicious"], cached["suspicious"]
            total_scanners = cached["total"]
            # The cached counts are objective; the block threshold is
            # per-guild policy, so the verdict is re-derived per lookup.
            is_bad = malicious >= 1 or suspicious >= cfg["threshold"]
            log.info(
                "%s hit the verdict cache (malicious=%s, suspicious=%s of %s scanners) – %s...",
                host,
                malicious,
                suspicious,
                total_scanners,
                "blocking" if is_bad else "allowing",
            )
            await self._debug(guild, f"Cached verdict for {cache_key}: {cached}")
            if is_bad:
                await self.handle_bad_link(
                    guild,
                    message,
                    malicious,
                    suspicious,
                    total_scanners,
                    raw,
                    list(cached["malicious_engines"]),
                    list(cached["suspicious_engines"]),
                    forwarded=forwarded,
                )
            return True

        # TLS validation runs before VirusTotal so a broken certificate blocks
        # without consuming the guild's limited request budget.
        if cfg["tls_checks"]:
            tls_issue = await self._check_tls_certificate(raw)
            if tls_issue is not None:
                log.info("%s failed TLS validation (%s), blocking...", host, tls_issue)
                await self._debug(guild, f"TLS validation failure for {raw}: {tls_issue}")
                await self.handle_bad_link(
                    guild,
                    message,
                    1,
                    0,
                    1,
                    host,
                    [f"TLS: {tls_issue}"],
                    [],
                    forwarded=forwarded,
                    block_reason="tls",
                )
                return True

        if await self._rate_limited(guild):
            log.warning(
                "API rate limit exceeded for guild %s – skipping further VirusTotal checks.",
                guild.id,
            )
            return False

        submit_url = None
        if scan_type == "ip":
            vt_url = f"{VIRUS_TOTAL_API}/ip_addresses/{host}"
        else:
            # The API expects a base64-url-safe representation of the
            # fragment-less URL (``cache_key``) without padding.
            encoded = base64.urlsafe_b64encode(cache_key.encode()).decode().rstrip("=")
            vt_url = f"{VIRUS_TOTAL_API}/urls/{encoded}"
            # The API has no submission endpoint for IPs, so only URLs can be
            # submitted for a fresh scan when no report exists yet.
            submit_url = cache_key

        await self._debug(guild, f"VirusTotal request URL: {vt_url} (type={scan_type})")
        attributes = await self._get_vt_attributes(guild, vt_url, headers, submit_url=submit_url)
        if attributes is None:
            return True

        malicious_engines, suspicious_engines, total_scanners = self._categorize_engines(
            attributes
        )
        malicious, suspicious = len(malicious_engines), len(suspicious_engines)
        await self._debug(
            guild,
            f"VirusTotal results – Malicious={malicious}, Suspicious={suspicious}, "
            f"Scanners={total_scanners}, Threshold={cfg['threshold']}",
        )

        is_bad = malicious >= 1 or suspicious >= cfg["threshold"]
        if is_bad:
            log.info("%s is malicious, blocking...", host)
            link_display = raw if scan_type == "ip" else attributes.get("url", raw)
            await self.handle_bad_link(
                guild,
                message,
                malicious,
                suspicious,
                total_scanners,
                link_display,
                malicious_engines,
                suspicious_engines,
                forwarded=forwarded,
            )
        else:
            log.info("%s passed all checks, allowing...", host)

        # Cache the raw counts per URL (never per host) so repeat lookups of
        # this exact address skip the metered request, while a different URL
        # on the same host still gets its own scan.
        self._store_cached_verdict(
            cache_key,
            {
                "malicious": malicious,
                "suspicious": suspicious,
                "total": total_scanners,
                "malicious_engines": malicious_engines,
                "suspicious_engines": suspicious_engines,
            },
        )
        return True

    # ----------------------------------------------------------------
    #  Event listeners
    # ----------------------------------------------------------------
    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        await self.check_links(message)

    @commands.Cog.listener()
    async def on_message_edit(self, before: discord.Message, after: discord.Message) -> None:
        # Discord also fires MESSAGE_UPDATE for non-content changes (embed/preview
        # generation, flag transitions, ...); re-scanning those would check the same
        # links twice, so only act when the text that is scanned actually changed.
        if before.content == after.content:
            return
        await self.check_links(after)
