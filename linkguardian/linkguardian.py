from __future__ import annotations

import asyncio
import base64
import contextlib
import contextvars
import ipaddress
import json
import logging
import re
import ssl
import time
import urllib.parse
import uuid
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any, Dict, List, Optional, Tuple

import aiohttp
import discord
from redbot.core import Config, checks, commands, data_manager, modlog

from .constants import (
    BROWSER_UA,
    EXCLUDED_ANALYZERS,
    EXPANSION_TIMEOUT,
    EXPANSION_TTL,
    IDENTIFIER,
    IPV4_REGEX,
    IPV6_REGEX,
    LINK_HITS_FLUSH_INTERVAL,
    MAX_EXPANSION_HOPS,
    MAX_TRACKED_LINKS,
    RATE_LIMIT,
    REDIRECT_STATUSES,
    TIME_WINDOW,
    TLS_CHECK_TIMEOUT,
    URL_REGEX,
    VERDICT_CACHE_MAX,
    VERDICT_TTL,
    VIRUS_TOTAL_API,
    VT_SCAN_MAX_ATTEMPTS,
    VT_SCAN_RETRY_DELAY,
    VT_SCAN_SUBMIT_WAIT,
    X509_V_ERR_CERT_HAS_EXPIRED,
    X509_V_ERR_CERT_NOT_YET_VALID,
    X509_V_ERR_HOSTNAME_MISMATCH,
)
from .utils import read_hosts_file_domains

log = logging.getLogger("red.OnyxAzryn-Cogs.LinkGuardian")
log.setLevel(logging.DEBUG)  # Debug entries are emitted; admins can toggle via config.

# Short ID tying together every log line produced while one action (a message
# scan or a command invocation) is processed.  ``_begin_action`` sets it at
# the entry point and the filter below injects it into every record, so no
# helper needs to plumb the ID through its own calls.  ContextVars are copied
# per asyncio task, which matches Red dispatching each event/command in its
# own task, so concurrent actions never share an ID.
_CORRELATION_ID: contextvars.ContextVar[str] = contextvars.ContextVar(
    "linkguardian_correlation_id", default=""
)


class _CorrelationFilter(logging.Filter):
    """Prefix every record logged during an action with that action's ID."""

    def __init__(self) -> None:
        super().__init__("linkguardian_correlation")

    def filter(self, record: logging.LogRecord) -> bool:
        correlation_id = _CORRELATION_ID.get()
        if correlation_id:
            # Hex prefix only – it never introduces stray ``%`` conversions.
            record.msg = f"[{correlation_id}] {record.msg}"
        return True


# Named loggers survive cog reloads, so drop any filter from a previous
# module instance before adding ours to keep prefixes from stacking up.
log.filters[:] = [f for f in log.filters if getattr(f, "name", None) != "linkguardian_correlation"]
log.addFilter(_CorrelationFilter())


def _begin_action() -> str:
    """Mint a correlation ID for the action running in the current task."""
    correlation_id = uuid.uuid4().hex[:8]
    _CORRELATION_ID.set(correlation_id)
    return correlation_id


JSONDict = Dict[str, Any]

# Pre-compiled patterns used for every message scan.
_UNIFIED_REGEX = re.compile(f"(?i)({URL_REGEX}|{IPV4_REGEX}|{IPV6_REGEX})")
_IP_REGEX = re.compile(f"({IPV4_REGEX}|{IPV6_REGEX})")


class LinkGuardian(commands.Cog):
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

        # domain -> True (blocked) / False (trusted); blocked wins on conflicts.
        # Domains act as wildcards: an entry also covers every subdomain below it.
        trusted, blocked = self._load_trust_lists()
        blocked = {entry.lower() for entry in blocked}
        self.seen_links: Dict[str, bool] = dict.fromkeys(
            (entry.lower() for entry in trusted), False
        )
        self.seen_links.update(dict.fromkeys(blocked, True))
        # Effective loaded entry counts; a domain on both lists counts once,
        # as blocked, because ``seen_links`` is updated with the denylist last.
        self._allow_count = sum(1 for verdict in self.seen_links.values() if not verdict)
        self._deny_count = len(self.seen_links) - self._allow_count

        log.info("Loaded %d trusted domains and %d blocked domains!", len(trusted), len(blocked))

        log.info("LinkGuardian Cog has loaded.")

    def _load_trust_lists(self) -> Tuple[List[str], List[str]]:
        """Load the bundled JSON/hosts files containing trusted and blocked domains."""
        bundled_path = data_manager.bundled_data_path(self)

        try:
            with open(bundled_path / "trusted_domains.json", encoding="utf-8") as f:
                trusted = json.load(f).get("trusted_domains", [])
        except Exception:
            log.exception("Failed to load trusted_domains.json")
            trusted = []

        blocked: List[str] = []
        for name in ("hosts.txt", "tif.txt", "ultimate.txt", "ips.txt"):
            try:
                with open(bundled_path / name, encoding="utf-8") as f:
                    blocked.extend(read_hosts_file_domains(f))
            except Exception:
                log.exception("Failed to load blocklist %s", name)

        return trusted, blocked

    async def cog_load(self) -> None:
        """Start the link-hit flush loop."""
        self._hits_flush_task = asyncio.create_task(self._hits_flush_loop())

    async def cog_unload(self) -> None:
        """Stop the flush loop, persist buffered hits and close the HTTP session."""
        log.info("LinkGuardian Cog is unloading – closing HTTP session.")
        task = self._hits_flush_task
        self._hits_flush_task = None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        try:
            await self._flush_all_pending_hits()
        except Exception:
            log.exception("Failed to persist buffered link hits on unload.")
        await self._http.close()

    # ----------------------------------------------------------------
    #  Utility helpers
    # ----------------------------------------------------------------
    @staticmethod
    async def ensure_api_key(ctx: commands.Context) -> bool:
        """
        Verify that a VirusTotal API key is stored in the shared API token
        storage.  Returns ``True`` if the key exists, otherwise informs the
        user and returns ``False``.
        """
        api = await ctx.bot.get_shared_api_tokens("virustotal")
        if api.get("api_key"):
            return True
        await ctx.send(
            "VirusTotal API Missing.\n\n"
            "Use `[p]set api virustotal` and type `api_key <your_api_key>` "
            "in the pop‑out box to set the API key."
        )
        return False

    async def _toggle_flag(self, guild: discord.Guild, key: str) -> bool:
        """Flip a boolean guild setting and return its new value."""
        setting = getattr(self.config.guild(guild), key)
        new_value = not await setting()
        await setting.set(new_value)
        return new_value

    async def _debug(self, guild: discord.Guild, message: str) -> None:
        """Log a debug message only when the guild has ``debug`` enabled."""
        if await self.config.guild(guild).debug():
            log.debug(message)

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

    @staticmethod
    def _extract_addresses(content: str) -> set[str]:
        """Pull URLs, IPv4 and IPv6 addresses from a message string (deduplicated)."""
        return set(_UNIFIED_REGEX.findall(content))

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

    @staticmethod
    def _default_scan_stats() -> JSONDict:
        """Fresh aggregate counter set used as the parse default."""
        return {
            "since": int(time.time()),
            "messages_scanned": 0,
            "links_scanned": 0,
            "links_expanded": 0,
            "threats_found": 0,
            "actions_taken": 0,
            "block_reasons": {"denylist": 0, "tls": 0, "virustotal": 0, "ssrf": 0},
            "punishments": {"ban": 0, "jail": 0, "warn": 0},
        }

    def _parse_scan_stats(self, raw: Any) -> JSONDict:
        """Decode the stored ``scan_stats`` payload, tolerating missing/odd keys."""
        stats = self._default_scan_stats()
        source: JSONDict = {}
        if isinstance(raw, dict):
            source = raw
        elif isinstance(raw, str) and raw:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                source = parsed
        numeric_keys = (
            "since",
            "messages_scanned",
            "links_scanned",
            "links_expanded",
            "threats_found",
            "actions_taken",
        )
        for key in numeric_keys:
            value = source.get(key)
            if isinstance(value, int):
                stats[key] = value
        for group in ("block_reasons", "punishments"):
            values = source.get(group)
            if isinstance(values, dict):
                for label, count in values.items():
                    if isinstance(count, int):
                        stats[group][label] = count
        return stats

    async def _bump_stats(
        self,
        guild: discord.Guild,
        counters: Optional[Dict[str, int]] = None,
        block_reason: Optional[str] = None,
        punishment: Optional[str] = None,
    ) -> None:
        """
        Add to the guild's aggregate scan counters.

        Takes only the ``scan_stats`` lock and releases it before returning,
        so it is never nested with the ``link_hits`` custom-group locks taken
        by the flush and clear helpers.
        """
        value = self.config.guild(guild).scan_stats
        async with value.get_lock():
            stats = self._parse_scan_stats(await value())
            for key, amount in (counters or {}).items():
                stats[key] = stats.get(key, 0) + amount
            if block_reason:
                reasons = stats["block_reasons"]
                reasons[block_reason] = reasons.get(block_reason, 0) + 1
            if punishment:
                punishments = stats["punishments"]
                punishments[punishment] = punishments.get(punishment, 0) + 1
            await value.set(json.dumps(stats))
        log.debug("Updated scan stats for guild %s: %s", guild.id, stats)

    async def _record_links(self, guild: discord.Guild, addresses: set[str]) -> None:
        """Accumulate per-guild hit counters for every host found in a message.

        Only the in-memory ``_hits_pending`` buffer is touched here; the
        actual Config write happens in ``_flush_link_hits``.  This keeps link
        tracking at zero storage writes per message regardless of how many
        hosts appear in it.
        """
        now = int(time.time())
        async with self._hits_buffer_lock:
            pending = self._hits_pending.setdefault(guild.id, {})
            for raw in addresses:
                host = self._host_of(raw)
                entry = pending.setdefault(host, {"count": 0, "last_seen": 0})
                entry["count"] += 1
                entry["last_seen"] = now
        await self._bump_stats(
            guild, {"messages_scanned": 1, "links_scanned": len(addresses)}
        )
        log.debug(
            "Buffered link hits for hosts %s in guild %s", sorted(map(self._host_of, addresses)), guild.id
        )

    async def _mark_flagged(self, guild: discord.Guild, link: str) -> None:
        """Remember that ``link`` tripped a bad-link verdict at least once in this guild."""
        host = self._host_of(link)
        async with self._hits_buffer_lock:
            entry = self._hits_pending.setdefault(guild.id, {}).setdefault(
                host, {"count": 0, "last_seen": int(time.time())}
            )
            entry["flagged"] = True
        log.debug("Marked host %s as flagged in stats for guild %s", host, guild.id)

    @staticmethod
    def _merge_hit_deltas(hits: JSONDict, deltas: JSONDict) -> JSONDict:
        """Apply buffered ``deltas`` onto a ``hits`` host map, in place."""
        for host, delta in deltas.items():
            entry = hits.get(host)
            if not isinstance(entry, dict):
                entry = {"count": 0, "last_seen": 0}
            entry["count"] = entry.get("count", 0) + delta.get("count", 0)
            entry["last_seen"] = max(entry.get("last_seen", 0), delta.get("last_seen", 0))
            if delta.get("flagged"):
                entry["flagged"] = True
            hits[host] = entry
        return hits

    async def _load_link_hits(self, guild_id: int) -> JSONDict:
        """Stored link hits for a guild merged with any not-yet-flushed buffer."""
        group = self.config.custom("link_hits", guild_id)
        stored = await group.all()
        hits = dict(stored) if isinstance(stored, dict) else {}
        async with self._hits_buffer_lock:
            pending = self._hits_pending.get(guild_id)
            if pending:
                hits = self._merge_hit_deltas(hits, pending)
        return hits

    async def _flush_link_hits(self, guild_id: int) -> None:
        """Write one guild's buffered hit deltas out as a single Config update.

        The whole per-guild host map is read, merged and rewritten under the
        document's own lock, and trimmed to ``MAX_TRACKED_LINKS`` in the same
        pass.  A failed write puts the deltas back into the buffer so the next
        flush retries them.
        """
        async with self._hits_buffer_lock:
            deltas = self._hits_pending.pop(guild_id, None)
        if not deltas:
            return
        group = self.config.custom("link_hits", guild_id)
        try:
            async with group.get_lock():
                stored = await group.all()
                current = dict(stored) if isinstance(stored, dict) else {}
                hits = self._merge_hit_deltas(current, deltas)
                if len(hits) > MAX_TRACKED_LINKS:
                    ranked = sorted(
                        hits.items(),
                        key=lambda kv: (kv[1].get("count", 0), kv[1].get("last_seen", 0)),
                        reverse=True,
                    )
                    hits = dict(ranked[:MAX_TRACKED_LINKS])
                    log.debug(
                        "Trimmed link stats for guild %s to %d hosts.",
                        guild_id,
                        MAX_TRACKED_LINKS,
                    )
                await group.set(hits)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception(
                "Failed to flush link hits for guild %s – retrying next cycle.", guild_id
            )
            async with self._hits_buffer_lock:
                self._merge_hit_deltas(self._hits_pending.setdefault(guild_id, {}), deltas)

    async def _flush_all_pending_hits(self) -> None:
        """Flush the buffers of every guild that currently has pending hits."""
        async with self._hits_buffer_lock:
            guild_ids = list(self._hits_pending)
        for guild_id in guild_ids:
            await self._flush_link_hits(guild_id)

    async def _hits_flush_loop(self) -> None:
        """Background task persisting buffered link hits at a fixed interval."""
        while True:
            await asyncio.sleep(LINK_HITS_FLUSH_INTERVAL)
            try:
                await self._flush_all_pending_hits()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Link hit flush cycle failed.")

    async def _clear_link_hits(self, guild: discord.Guild) -> None:
        """Drop all buffered and stored link hits for ``guild``."""
        async with self._hits_buffer_lock:
            self._hits_pending.pop(guild.id, None)
        group = self.config.custom("link_hits", guild.id)
        async with group.get_lock():
            await group.clear()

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

    def _unknown_seen_hosts(self, link_hits: JSONDict) -> List[Tuple[str, JSONDict]]:
        """
        Tracked hosts that match no allowlist or denylist entry.

        These are the hosts VirusTotal had to judge because no bundled list
        covered them.  Ordered by hit count, most-hit first.
        """
        unknown = []
        for host, entry in link_hits.items():
            if self._lookup_trust_list(host) is None:
                unknown.append((host, entry if isinstance(entry, dict) else {}))
        unknown.sort(
            key=lambda kv: (kv[1].get("count", 0), kv[1].get("last_seen", 0)), reverse=True
        )
        return unknown

    @staticmethod
    def _format_hit_line(idx: int, host: str, entry: JSONDict) -> str:
        """Render one ranked host row for the ``top``/``unknown`` listings."""
        count = entry.get("count", 0)
        hits = f"{count} hit" if count == 1 else f"{count} hits"
        last_seen = entry.get("last_seen")
        recent = f" · last seen <t:{int(last_seen)}:R>" if last_seen else ""
        flagged = " · ⚠️ flagged" if entry.get("flagged") else ""
        return f"**{idx}.** `{host}` — {hits}{recent}{flagged}"

    def _uptime_text(self) -> str:
        """Human-readable uptime of the current cog load (last restart)."""
        total = int((datetime.now(UTC) - self._started_at).total_seconds())
        days, rem = divmod(total, 86400)
        hours, rem = divmod(rem, 3600)
        minutes, seconds = divmod(rem, 60)
        if days:
            return f"{days}d {hours}h {minutes}m"
        if hours:
            return f"{hours}h {minutes}m"
        return f"{minutes}m {seconds}s"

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

    def _lookup_trust_list(self, host: str) -> Optional[Tuple[str, bool]]:
        """
        Look up ``host`` in the trust lists.

        IPs are matched exactly.  Domains match as wildcards: an entry also
        covers any subdomain beneath it, with the most specific entry winning.
        Returns ``(matched_entry, is_blocked)`` or ``None`` when unknown.
        """
        if _IP_REGEX.fullmatch(host):
            verdict = self.seen_links.get(host)
            return (host, verdict) if verdict is not None else None

        labels = host.lower().split(".")
        for i in range(len(labels)):
            entry = ".".join(labels[i:])
            verdict = self.seen_links.get(entry)
            if verdict is not None:
                return entry, verdict
        return None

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

    async def _log_to_modlog(
        self,
        guild: discord.Guild,
        member: discord.Member,
        reason: str,
        action_type: str = "ban",
    ) -> None:
        """Create a Modlog case and send an embed to the optional ``modlog_channel``."""
        try:
            await modlog.create_case(
                self.bot,
                guild,
                datetime.now(UTC),
                user=member,
                moderator=guild.me,
                reason=reason,
                action_type=action_type,
            )
            log.info(
                "Modlog case created for %s (%s) – action: %s", member, member.id, action_type
            )
        except Exception as exc:  # pragma: no cover – defensive
            log.debug("Modlog creation failed (non‑critical): %s", exc)

        channel = guild.get_channel(await self.config.guild(guild).modlog_channel())
        if not channel:
            log.debug("No modlog channel configured for guild %s.", guild.id)
            return
        embed = discord.Embed(
            title="User Moderation",
            description=f"**User:** {member} ({member.id})\n**Reason:** {reason}",
            color=discord.Color.red(),
            timestamp=datetime.now(UTC),
        )
        embed.set_footer(text=f"Guild: {guild.name}")
        try:
            await channel.send(embed=embed)
            log.debug("Sent modlog embed to channel %s in guild %s", channel.id, guild.id)
        except discord.Forbidden:
            log.warning("Missing permissions to send to configured modlog channel %s", channel.id)
        except discord.HTTPException:
            log.warning("Failed to send embed to modlog channel %s", channel.id)

    # ----------------------------------------------------------------
    #  Configuration commands
    # ----------------------------------------------------------------
    @commands.group(aliases=["lg"])
    @commands.guild_only()
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian(self, ctx: commands.Context) -> None:
        """Manage LinkGuardian link checking."""

    @linkguardian.command(name="enable")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_toggle(self, ctx: commands.Context) -> None:
        """Toggle link checking."""
        _begin_action()
        if not await self.ensure_api_key(ctx):
            return

        state = "enabled" if await self._toggle_flag(ctx.guild, "enabled") else "disabled"
        await ctx.send(f"LinkGuardian is now {state}.")
        log.info("LinkGuardian toggled to %s for guild %s", state, ctx.guild.id)

    @linkguardian.command(name="reset")
    @checks.admin_or_permissions(manage_guild=True)
    async def reset_settings(self, ctx: commands.Context) -> None:
        """Reset LinkGuardian settings to default."""
        _begin_action()
        await self.config.guild(ctx.guild).clear()
        # Link hits live outside the guild settings document now, so the
        # guild-wide clear above does not touch them.
        await self._clear_link_hits(ctx.guild)
        await ctx.send("LinkGuardian settings have been reset to default.")
        log.info("LinkGuardian settings reset to default by %s in guild %s", ctx.author, ctx.guild.id)

    @linkguardian.command(name="status")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_status(self, ctx: commands.Context) -> None:
        """Show the current status of LinkGuardian settings."""
        _begin_action()
        await ctx.send(embed=await self._get_status_embed(ctx.guild))

    @linkguardian.group(name="top", invoke_without_command=True)
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_top(self, ctx: commands.Context, limit: int = 10) -> None:
        """
        Show the most frequently posted links in this server.

        Counts every host LinkGuardian has seen while enabled and link
        tracking is on.  ``limit`` is between 1 and 25.
        """
        _begin_action()
        limit = max(1, min(limit, 25))
        stats = await self._load_link_hits(ctx.guild.id)
        if not stats:
            await ctx.send("No links have been tracked yet.")
            return

        ranked = sorted(
            stats.items(),
            key=lambda kv: (kv[1].get("count", 0), kv[1].get("last_seen", 0)),
            reverse=True,
        )[:limit]

        lines = [
            self._format_hit_line(idx, host, entry)
            for idx, (host, entry) in enumerate(ranked, start=1)
        ]

        total_hits = sum(entry.get("count", 0) for entry in stats.values())
        embed = discord.Embed(
            title=f"Top {len(ranked)} link hits",
            description="\n".join(lines),
            color=discord.Color.blue(),
        )
        embed.set_footer(text=f"{len(stats)} hosts tracked · {total_hits} total hits")
        await ctx.send(embed=embed)

    @linkguardian_top.command(name="clear")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_top_clear(self, ctx: commands.Context) -> None:
        """Clear all tracked link statistics for this server."""
        _begin_action()
        await self._clear_link_hits(ctx.guild)
        await ctx.send("LinkGuardian link statistics have been cleared.")
        log.info(
            "LinkGuardian link statistics cleared by %s in guild %s", ctx.author, ctx.guild.id
        )

    @linkguardian.group(name="stats", invoke_without_command=True)
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_stats(self, ctx: commands.Context) -> None:
        """
        Show descriptive scan statistics for this server.

        Covers everything LinkGuardian has seen while link tracking was
        enabled: messages and links scanned, shortened links expanded, threats
        found, how they were caught and how senders were punished.
        """
        _begin_action()
        guild_cfg = self.config.guild(ctx.guild)
        raw = await guild_cfg.scan_stats()
        if not raw:
            await ctx.send("No LinkGuardian statistics have been recorded yet.")
            return

        stats = self._parse_scan_stats(raw)
        link_hits = await self._load_link_hits(ctx.guild.id)
        flagged = sum(
            1
            for entry in link_hits.values()
            if isinstance(entry, dict) and entry.get("flagged")
        )

        scanned = stats["links_scanned"]
        threats = stats["threats_found"]
        rate = f"{threats / scanned * 100:.1f}%" if scanned else "0%"
        reasons = stats["block_reasons"]
        punishments = stats["punishments"]

        embed = discord.Embed(
            title="LinkGuardian Statistics",
            color=discord.Color.blue(),
            timestamp=datetime.now(UTC),
        )
        embed.add_field(name="Tracking since", value=f"<t:{stats['since']}:R>", inline=True)
        embed.add_field(
            name="Messages scanned", value=str(stats["messages_scanned"]), inline=True
        )
        embed.add_field(name="Links scanned", value=str(scanned), inline=True)
        embed.add_field(name="Links expanded", value=str(stats["links_expanded"]), inline=True)
        embed.add_field(name="Threats found", value=str(threats), inline=True)
        embed.add_field(name="Threat rate", value=rate, inline=True)
        embed.add_field(
            name="Blocked by",
            value=(
                f"Denylist: {reasons.get('denylist', 0)}\n"
                f"SSRF guard: {reasons.get('ssrf', 0)}\n"
                f"TLS failures: {reasons.get('tls', 0)}\n"
                f"VirusTotal: {reasons.get('virustotal', 0)}"
            ),
            inline=False,
        )
        embed.add_field(
            name="Punishments applied",
            value=(
                f"Bans: {punishments.get('ban', 0)}\n"
                f"Jails: {punishments.get('jail', 0)}\n"
                f"Warnings: {punishments.get('warn', 0)}"
            ),
            inline=False,
        )
        embed.add_field(name="Flagged hosts", value=str(flagged), inline=True)
        embed.add_field(
            name="Loaded lists",
            value=(f"Allowlist: {self._allow_count}\n" f"Denylist: {self._deny_count}"),
            inline=True,
        )
        embed.add_field(name="Uptime", value=self._uptime_text(), inline=True)
        embed.add_field(
            name="Seen off-list hosts",
            value=str(len(self._unknown_seen_hosts(link_hits))),
            inline=True,
        )
        embed.set_footer(
            text="Reset with [p]linkguardian stats reset · "
            "list seen hosts with [p]linkguardian stats unknown"
        )
        await ctx.send(embed=embed)

    @linkguardian_stats.command(name="unknown")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_stats_unknown(self, ctx: commands.Context, limit: int = 15) -> None:
        """
        List seen hosts that appear on no allowlist or denylist.

        These are the hosts VirusTotal had to judge because none of the
        bundled lists covered them.  ``limit`` is between 1 and 25.
        """
        _begin_action()
        limit = max(1, min(limit, 25))
        link_hits = await self._load_link_hits(ctx.guild.id)
        unknown = self._unknown_seen_hosts(link_hits)
        if not unknown:
            await ctx.send("Every tracked host matches a bundled list.")
            return

        lines = [
            self._format_hit_line(idx, host, entry)
            for idx, (host, entry) in enumerate(unknown[:limit], start=1)
        ]
        embed = discord.Embed(
            title=f"Seen off-list hosts ({len(unknown)})",
            description="\n".join(lines),
            color=discord.Color.orange(),
        )
        embed.set_footer(
            text=(
                f"Showing {min(limit, len(unknown))} of {len(unknown)} · checked against "
                f"{self._allow_count} allowlist and {self._deny_count} denylist entries"
            )
        )
        await ctx.send(embed=embed)

    @linkguardian_stats.command(name="reset")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_stats_reset(self, ctx: commands.Context) -> None:
        """Reset the scan statistics for this server."""
        _begin_action()
        await self.config.guild(ctx.guild).scan_stats.clear()
        await ctx.send("LinkGuardian scan statistics have been reset.")
        log.info(
            "LinkGuardian scan statistics reset by %s in guild %s", ctx.author, ctx.guild.id
        )

    @linkguardian.group(name="set")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_setgroup(self, ctx: commands.Context) -> None:
        """Set various configurations for LinkGuardian."""

    @linkguardian_setgroup.command(name="debug")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_debug(self, ctx: commands.Context) -> None:
        """Toggle debugging logs."""
        _begin_action()
        state = "enabled" if await self._toggle_flag(ctx.guild, "debug") else "disabled"
        await ctx.send(f"LinkGuardian debug logging is now {state}.")
        log.info(
            "LinkGuardian debug logging %s by %s in guild %s", state, ctx.author, ctx.guild.id
        )

    @linkguardian_setgroup.command(name="dmuser")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_dmuser(self, ctx: commands.Context) -> None:
        """Enable/Disable Sending DM Notifications to the User."""
        _begin_action()
        dmuser = await self._toggle_flag(ctx.guild, "dmuser")
        await ctx.send(
            f"LinkGuardian {'will' if dmuser else 'will not'} send a DM to the user when triggered."
        )
        log.info(
            "LinkGuardian DM notifications %s by %s in guild %s",
            "enabled" if dmuser else "disabled",
            ctx.author,
            ctx.guild.id,
        )

    @linkguardian_setgroup.command(name="tls")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_tls(self, ctx: commands.Context) -> None:
        """
        Enable/Disable TLS certificate checks on URL checks.

        When enabled, every HTTPS URL is validated for a trusted certificate
        chain, a hostname (SNI) match and a valid (unexpired) certificate.
        """
        _begin_action()
        tls_checks = await self._toggle_flag(ctx.guild, "tls_checks")
        await ctx.send(
            f"LinkGuardian {'will' if tls_checks else 'will not'} validate TLS certificates "
            "(trusted chain, hostname match, expiry) when checking HTTPS links."
        )
        log.info(
            "LinkGuardian TLS checks %s by %s in guild %s",
            "enabled" if tls_checks else "disabled",
            ctx.author,
            ctx.guild.id,
        )

    @linkguardian_setgroup.command(name="tracking")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_tracking(self, ctx: commands.Context) -> None:
        """Enable/Disable per-server tracking used by the ``top`` and ``stats`` commands."""
        _begin_action()
        track = await self._toggle_flag(ctx.guild, "track_links")
        await ctx.send(
            "LinkGuardian "
            f"{'will' if track else 'will not'} track link hits and scan statistics "
            "for `[p]linkguardian top` and `[p]linkguardian stats`."
        )
        log.info(
            "LinkGuardian link tracking %s by %s in guild %s",
            "enabled" if track else "disabled",
            ctx.author,
            ctx.guild.id,
        )

    @linkguardian_setgroup.command(name="forwards")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_forwards(self, ctx: commands.Context) -> None:
        """Enable/Disable scanning links inside forwarded messages."""
        _begin_action()
        scan = await self._toggle_flag(ctx.guild, "scan_forwards")
        await ctx.send(
            "LinkGuardian "
            f"{'will' if scan else 'will not'} scan links inside forwarded messages."
        )
        log.info(
            "LinkGuardian forward scanning %s by %s in guild %s",
            "enabled" if scan else "disabled",
            ctx.author,
            ctx.guild.id,
        )

    @linkguardian_setgroup.command(name="exclude")
    @checks.admin_or_permissions(manage_guild=True)
    async def exclude_roles(self, ctx: commands.Context, *roles: discord.Role) -> None:
        """Exclude or include the given roles from link checking."""
        _begin_action()
        excluded = await self.config.guild(ctx.guild).excluded_roles()
        for role in roles:
            if role.id in excluded:
                excluded.remove(role.id)
            else:
                excluded.append(role.id)
        await self.config.guild(ctx.guild).excluded_roles.set(excluded)

        role_list = "\n".join(f"- {ctx.guild.get_role(r).name}" for r in excluded) or "None"
        await ctx.send(f"The following roles have been excluded from LinkGuardian:\n{role_list}")
        log.info(
            "LinkGuardian excluded roles updated by %s in guild %s: %s",
            ctx.author,
            ctx.guild.id,
            excluded or "none",
        )

    @linkguardian_setgroup.command(name="modlog")
    @checks.admin_or_permissions(manage_guild=True)
    async def set_modlog_channel(self, ctx: commands.Context, channel: discord.TextChannel) -> None:
        """Set the modlog channel where moderation actions like bans will be logged."""
        _begin_action()
        await self.config.guild(ctx.guild).modlog_channel.set(channel.id)
        await ctx.send(f"Modlog channel set to: {channel.mention}")
        log.info(
            "LinkGuardian modlog channel set to %s by %s in guild %s",
            channel.id,
            ctx.author,
            ctx.guild.id,
        )

    @linkguardian_setgroup.command(name="punishment")
    @checks.admin_or_permissions(manage_guild=True)
    async def set_punishment(
        self,
        ctx: commands.Context,
        action: str,
        role: Optional[discord.Role] = None,
        channel: Optional[discord.TextChannel] = None,
    ) -> None:
        """
        Set punishment for sending malicious links.

        ``action`` can be ``warn``, ``ban`` or ``punish``.  ``punish`` requires
        both a role and a channel (the “jail” channel).
        """
        _begin_action()
        act = action.lower()
        if act not in {"warn", "ban", "punish"}:
            await ctx.send("Invalid action. Please choose 'warn', 'ban', or 'punish'.")
            return
        if act == "punish" and (role is None or channel is None):
            await ctx.send(
                "Please specify the role and channel to set for punishment.\r"
                "Remember! You will NEED to set up the channel to be an appropriate Jail!"
            )
            return

        conf = self.config.guild(ctx.guild)
        await conf.punishment_action.set(act)
        await conf.punishment_role.set(role.id if act == "punish" else None)
        await conf.punishment_channel.set(channel.id if channel else None)

        if act == "ban":
            await ctx.send("Senders of malicious links will be banned.")
        elif act == "punish":
            await ctx.send(
                f"Senders of malicious links will be punished with the role: {role.name} "
                f"and limited to {channel.name}.\r"
                "Remember! You will NEED to set up the channel to be an appropriate Jail!"
            )
        else:
            await ctx.send("Senders of malicious links will be informed only.")

        log.info(
            "LinkGuardian punishment set to %s (role=%s, channel=%s) by %s in guild %s",
            act,
            role.id if act == "punish" else None,
            channel.id if channel else None,
            ctx.author,
            ctx.guild.id,
        )

    @linkguardian_setgroup.command(name="reportschannel")
    @checks.admin_or_permissions(manage_guild=True)
    async def set_reports_channel(self, ctx: commands.Context, channel: discord.TextChannel) -> None:
        """Set the channel where reports will be sent."""
        _begin_action()
        await self.config.guild(ctx.guild).report_channel.set(channel.id)
        await ctx.send(f"Reports channel set to: {channel.mention}")
        log.info(
            "LinkGuardian reports channel set to %s by %s in guild %s",
            channel.id,
            ctx.author,
            ctx.guild.id,
        )

    @linkguardian_setgroup.command(name="threshold")
    @checks.admin_or_permissions(manage_guild=True)
    async def set_threshold(self, ctx: commands.Context, threshold: int) -> None:
        """Set the threshold of number of malicious returns before taking action."""
        _begin_action()
        if threshold <= 0:
            await ctx.send("Please provide a non‑negative number value for the threshold.")
            return

        try:
            await self.config.guild(ctx.guild).threshold.set(threshold)
            await ctx.send(f"VirusTotal threshold set to {threshold} positive returns")
            log.info(
                "LinkGuardian threshold set to %s by %s in guild %s",
                threshold,
                ctx.author,
                ctx.guild.id,
            )
        except Exception:  # pragma: no cover – defensive
            log.exception("Failed to set VirusTotal threshold in guild %s", ctx.guild.id)
            await ctx.send("Failed to set the threshold – an unexpected error occurred.")

    # ----------------------------------------------------------------
    #  Status embed builder
    # ----------------------------------------------------------------
    @staticmethod
    def _status_text(value: bool) -> str:
        return "✅ Enabled" if value else "❌ Disabled"

    async def _get_status_embed(self, guild: discord.Guild) -> discord.Embed:
        """Collect configuration and runtime data and return a nicely formatted embed."""
        api_tokens = await self.bot.get_shared_api_tokens("virustotal")
        cfg = await self.config.guild(guild).all()

        embed = discord.Embed(title="LinkGuardian Status", color=discord.Color.blue())
        embed.add_field(
            name="Link checking", value=self._status_text(cfg["enabled"]), inline=False
        )
        embed.add_field(
            name="VirusTotal API key",
            value="✅ Set" if api_tokens.get("api_key") else "❌ Not set",
            inline=False,
        )

        punishment_role = guild.get_role(cfg["punishment_role"])
        punishment_channel = guild.get_channel(cfg["punishment_channel"])
        if cfg["punishment_action"] == "punish" and punishment_role and punishment_channel:
            action_value = f"Punish them to `{punishment_role.name}` in `{punishment_channel.name}`"
        else:
            action_value = "Warn" if cfg["punishment_action"] == "warn" else "Ban"
        embed.add_field(name="Action upon detection", value=action_value, inline=False)

        report_chan = guild.get_channel(cfg["report_channel"])
        embed.add_field(
            name="Reports channel", value=report_chan.name if report_chan else "Not set", inline=False
        )
        modlog_chan = guild.get_channel(cfg["modlog_channel"])
        embed.add_field(
            name="Modlog channel", value=modlog_chan.name if modlog_chan else "Not set", inline=False
        )

        embed.add_field(
            name="Threshold", value=f"{cfg['threshold']} virus scanning vendors", inline=False
        )
        embed.add_field(
            name="Debug Logging", value=self._status_text(cfg["debug"]), inline=False
        )
        embed.add_field(
            name="DM User", value=self._status_text(cfg["dmuser"]), inline=False
        )
        embed.add_field(
            name="Follow redirect chains", value="✅ Always on", inline=False
        )
        embed.add_field(
            name="TLS certificate checks",
            value=self._status_text(cfg["tls_checks"]),
            inline=False,
        )
        embed.add_field(
            name="Track link hits",
            value=self._status_text(cfg["track_links"]),
            inline=False,
        )
        embed.add_field(
            name="Scan forwarded messages",
            value=self._status_text(cfg["scan_forwards"]),
            inline=False,
        )
        embed.add_field(
            name="Tracked hosts",
            value=str(len(await self._load_link_hits(guild.id))),
            inline=False,
        )

        excluded_names = ", ".join(
            role.name
            for role_id in cfg["excluded_roles"]
            if (role := guild.get_role(role_id)) is not None
        )
        embed.add_field(
            name="Excluded roles from link checking",
            value=excluded_names or "None",
            inline=False,
        )
        return embed

    # ----------------------------------------------------------------
    #  Messaging helpers (DM & report channel)
    # ----------------------------------------------------------------
    async def _send_dm_to_user(self, member: discord.Member, embed: discord.Embed) -> None:
        """Send a DM to ``member`` if the guild configuration permits it."""
        if not await self.config.guild(member.guild).dmuser():
            log.debug("DM notifications disabled for guild %s – skipping DM.", member.guild.id)
            return

        try:
            await member.send(embed=embed)
            log.debug("Sent DM notification to user %s (%s).", member, member.id)
        except discord.Forbidden:
            log.warning("Cannot DM user %s (%s) – blocked or privacy settings.", member, member.id)
        except discord.HTTPException as exc:
            log.warning("Failed to DM user %s (%s): %s", member, member.id, exc)

    async def _send_to_reports_channel(self, guild: discord.Guild, embed: discord.Embed) -> None:
        """Post the embed in the configured reports channel, if any."""
        channel_id = await self.config.guild(guild).report_channel()
        if not channel_id:
            log.debug("Reports channel not configured for guild %s", guild.id)
            return

        channel = guild.get_channel(channel_id)
        if not channel:
            log.warning("Configured reports channel %s not found in guild %s", channel_id, guild.id)
            return

        try:
            await channel.send(embed=embed)
            log.debug("Posted report embed to channel %s in guild %s", channel_id, guild.id)
        except discord.Forbidden:
            log.warning("Missing permissions to send to reports channel %s", channel_id)
        except discord.HTTPException as exc:
            log.warning("Failed to send report embed to channel %s: %s", channel_id, exc)

    # ----------------------------------------------------------------
    #  Core link-checking logic
    # ----------------------------------------------------------------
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
        if parsed.scheme != "https" or not host or _IP_REGEX.fullmatch(host):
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
        if _IP_REGEX.fullmatch(host):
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
    #  Embed title/description for the scan outcome
    # ----------------------------------------------------------------
    async def determine_mal_sus(
        self, malicious: int, suspicious: int, total_scanners: int
    ) -> Tuple[str, str]:
        """Return a title and description based on the scan outcome."""
        if malicious and suspicious:
            title = "Malicious and Suspicious Link Found"
        elif malicious:
            title = "Malicious Link Found"
        elif suspicious:
            title = "Suspicious Link Found"
        else:
            title = "Link Found"

        if malicious and suspicious:
            description = (
                f"Found Malicious by: {malicious} of {total_scanners} virus scanners\n"
                f"Found Suspicious by: {suspicious} of {total_scanners} virus scanners"
            )
        elif malicious:
            description = f"Found Malicious by: {malicious} of {total_scanners} virus scanners"
        elif suspicious:
            description = f"Found Suspicious by: {suspicious} of {total_scanners} virus scanners"
        else:
            description = "No malicious or suspicious detections."

        return title, description

    # ----------------------------------------------------------------
    #  Main handler – called when a link is deemed “bad”
    # ----------------------------------------------------------------
    async def handle_bad_link(
        self,
        guild: discord.Guild,
        message: discord.Message,
        num_malicious: int,
        num_suspicious: int,
        total_scanners: int,
        link: str,
        malicious_engines: List[str],
        suspicious_engines: List[str],
        forwarded: bool = False,
        block_reason: str = "virustotal",
    ) -> None:
        """
        Create the report embed, apply punishment and notify the user/reports channel.

        ``block_reason`` categorises the detection for the aggregate stats and
        is one of ``denylist``, ``tls`` or ``virustotal``.
        """
        member = message.author
        log.info(
            "Bad link tripped in guild %s: user=%s (%s) link=%s "
            "malicious=%s suspicious=%s scanners=%s forwarded=%s",
            guild.id,
            member,
            member.id,
            link,
            num_malicious,
            num_suspicious,
            total_scanners,
            forwarded,
        )
        cfg = await self.config.guild(guild).all()
        await self._mark_flagged(guild, link)
        if cfg["track_links"]:
            await self._bump_stats(guild, {"threats_found": 1}, block_reason=block_reason)

        title, description = await self.determine_mal_sus(
            num_malicious, num_suspicious, total_scanners
        )
        embed = discord.Embed(
            title=title,
            description=description,
            color=discord.Color.red(),
            timestamp=datetime.now(UTC),
        )
        embed.add_field(name="User", value=f"{member} ({member.id})", inline=False)
        embed.add_field(name="Link", value=link, inline=False)
        if forwarded:
            embed.add_field(
                name="Delivered via",
                value="Forwarded message – the sender may not have written the link.",
                inline=False,
            )
        embed.add_field(
            name="Malicious Engines",
            value=", ".join(malicious_engines) or "None",
            inline=False,
        )
        embed.add_field(
            name="Suspicious Engines",
            value=", ".join(suspicious_engines) or "None",
            inline=False,
        )
        embed.set_footer(text=f"Total Scanners: {total_scanners}")

        if num_malicious >= 1 or num_suspicious >= cfg["threshold"]:
            log.info(
                "Punishment threshold met in guild %s – applying '%s' punishment to %s (%s).",
                guild.id,
                cfg["punishment_action"],
                member,
                member.id,
            )
            await self._apply_punishment(message, cfg, embed)
        else:
            log.debug(
                "Punishment threshold not met in guild %s "
                "(malicious=%s, suspicious=%s, threshold=%s) – no action taken.",
                guild.id,
                num_malicious,
                num_suspicious,
                cfg["threshold"],
            )

        await self._send_dm_to_user(member, embed)
        await self._send_to_reports_channel(guild, embed)

    async def _apply_punishment(
        self, message: discord.Message, cfg: JSONDict, embed: discord.Embed
    ) -> None:
        """Ban, role-jail or merely warn the member, then delete the offending message."""
        guild = message.guild
        member = message.author

        if cfg["track_links"]:
            punishment = {"ban": "ban", "punish": "jail"}.get(cfg["punishment_action"], "warn")
            await self._bump_stats(guild, {"actions_taken": 1}, punishment=punishment)

        if cfg["punishment_action"] == "ban":
            await self._log_to_modlog(
                guild, member, reason="Malicious link detected", action_type="ban"
            )
            try:
                await guild.ban(member, reason="Malicious link detected")
                log.info("Banned %s (%s) in guild %s for malicious link.", member, member.id, guild.id)
            except discord.Forbidden:
                log.error("Missing permissions to ban %s (%s)", member, member.id)
            except discord.HTTPException as exc:
                log.error("Ban failed for %s (%s): %s", member, member.id, exc)

        elif cfg["punishment_action"] == "punish":
            jail_channel = guild.get_channel(cfg["punishment_channel"])
            jail_role = guild.get_role(cfg["punishment_role"])
            embed.add_field(
                name="Alert!",
                value=(
                    "You have sent a link that is considered malicious and have been "
                    "disabled from sending further messages.\n"
                    f"You can appeal this status in "
                    f"`{jail_channel.name if jail_channel else '???'}` channel."
                ),
                inline=False,
            )
            await self._log_to_modlog(
                guild, member, reason="Malicious link detected", action_type="softban"
            )
            try:
                removed = [r for r in member.roles if r != guild.default_role]
                await member.remove_roles(*removed)
                if jail_role:
                    await member.add_roles(jail_role)
                log.info(
                    "Removed %d role(s) from %s (%s) and applied jail role %s in guild %s.",
                    len(removed),
                    member,
                    member.id,
                    jail_role.name if jail_role else "none",
                    guild.id,
                )
            except discord.Forbidden:
                log.warning(
                    "Missing permissions to modify roles for %s (%s)", member, member.id
                )
            except discord.HTTPException as exc:
                log.warning("Role modification failed for %s (%s): %s", member, member.id, exc)

        if not any(role.id in cfg["excluded_roles"] for role in member.roles):
            try:
                await message.delete()
                log.debug(
                    "Deleted message %s from %s (%s) in guild %s.",
                    message.id,
                    member,
                    member.id,
                    guild.id,
                )
            except discord.NotFound:
                log.debug("Message %s already deleted.", message.id)
            except discord.Forbidden:
                log.warning(
                    "Missing permissions to delete message from %s (%s).", member, member.id
                )
            except discord.HTTPException as exc:
                log.warning("Failed to delete message from %s (%s): %s", member, member.id, exc)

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
