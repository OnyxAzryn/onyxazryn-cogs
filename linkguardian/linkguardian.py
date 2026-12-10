from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import ssl
import time
import urllib.parse
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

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
    MAX_EXPANSION_HOPS,
    MAX_TRACKED_LINKS,
    RATE_LIMIT,
    REDIRECT_STATUSES,
    TIME_WINDOW,
    TLS_CHECK_TIMEOUT,
    URL_REGEX,
    VIRUS_TOTAL_API,
    VT_SCAN_MAX_ATTEMPTS,
    VT_SCAN_RETRY_DELAY,
    X509_V_ERR_CERT_HAS_EXPIRED,
    X509_V_ERR_CERT_NOT_YET_VALID,
    X509_V_ERR_HOSTNAME_MISMATCH,
)
from .utils import read_domain_list_file, read_hosts_file_domains

log = logging.getLogger("red.OnyxAzryn-Cogs.LinkGuardian")
log.setLevel(logging.DEBUG)  # Debug entries are emitted; admins can toggle via config.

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
            expand_links=True,
            tls_checks=True,
            track_links=True,
            # host -> {"count": int, "last_seen": unix ts, "flagged": bool},
            # JSON-encoded as a single string value.  A dict default would
            # register a Group, and storing a real dict under a value default
            # breaks ``group.all()`` merges on older Config versions, so the
            # payload is kept as a string and parsed in code.  Mutations are
            # guarded with ``get_lock()`` since Config has no atomic apply.
            link_hits="",
        )

        # Runtime state
        self._rate_tracker: defaultdict[int, deque[float]] = defaultdict(deque)
        self._http: aiohttp.ClientSession = aiohttp.ClientSession()
        # shortened URL -> (final URL, expiry)
        self._expansion_cache: Dict[str, Tuple[str, float]] = {}

        # domain -> True (blocked) / False (trusted); blocked wins on conflicts.
        # Domains act as wildcards: an entry also covers every subdomain below it.
        trusted, blocked = self._load_trust_lists()
        blocked = {entry.lower() for entry in blocked}
        self.seen_links: Dict[str, bool] = dict.fromkeys(
            (entry.lower() for entry in trusted), False
        )
        self.seen_links.update(dict.fromkeys(blocked, True))

        log.info("Loaded %d trusted domains and %d blocked domains!", len(trusted), len(blocked))

        self._shortener_domains: FrozenSet[str] = self._load_shortener_domains()
        log.info("Loaded %d URL shortener domains!", len(self._shortener_domains))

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

    def _load_shortener_domains(self) -> FrozenSet[str]:
        """Load the bundled file containing known URL shortener domains."""
        bundled_path = data_manager.bundled_data_path(self)

        try:
            with open(bundled_path / "url_shorteners.txt", encoding="utf-8") as f:
                domains = read_domain_list_file(f)
        except Exception:
            log.exception("Failed to load url_shorteners.txt")
            domains = []

        return frozenset(domain.lower() for domain in domains)

    async def cog_load(self) -> None:
        """Re-encode any legacy dict-form link stats as the JSON-string form."""
        for guild_id, data in (await self.config.all_guilds()).items():
            legacy = data.get("link_hits")
            if isinstance(legacy, dict):
                await self.config.guild_from_id(guild_id).link_hits.set(json.dumps(legacy))

    async def cog_unload(self) -> None:
        """Close the aiohttp session when the cog is unloaded."""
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

    @staticmethod
    def _host_of(address: str) -> str:
        """Normalise a URL/IP string down to the lowercased host used as stats key."""
        return (urllib.parse.urlparse(address).hostname or address).lower()

    @staticmethod
    def _parse_link_hits(raw: Any) -> JSONDict:
        """Decode the stored ``link_hits`` payload, tolerating legacy/None forms."""
        if isinstance(raw, dict):
            return dict(raw)
        if isinstance(raw, str) and raw:
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                return {}
            return parsed if isinstance(parsed, dict) else {}
        return {}

    async def _record_links(self, guild: discord.Guild, addresses: set[str]) -> None:
        """Increment per-guild hit counters for every host found in a message."""
        now = int(time.time())
        value = self.config.guild(guild).link_hits
        async with value.get_lock():
            stats = self._parse_link_hits(await value())
            for raw in addresses:
                host = self._host_of(raw)
                entry = stats.get(host)
                if isinstance(entry, dict):
                    entry["count"] = entry.get("count", 0) + 1
                    entry["last_seen"] = now
                else:
                    stats[host] = {"count": 1, "last_seen": now}
            if len(stats) > MAX_TRACKED_LINKS:
                ranked = sorted(
                    stats.items(),
                    key=lambda kv: (kv[1].get("count", 0), kv[1].get("last_seen", 0)),
                    reverse=True,
                )
                stats = dict(ranked[:MAX_TRACKED_LINKS])
            await value.set(json.dumps(stats))

    async def _mark_flagged(self, guild: discord.Guild, link: str) -> None:
        """Remember that ``link`` tripped a bad-link verdict at least once in this guild."""
        host = self._host_of(link)
        value = self.config.guild(guild).link_hits
        async with value.get_lock():
            stats = self._parse_link_hits(await value())
            entry = stats.setdefault(host, {"count": 0, "last_seen": int(time.time())})
            entry["flagged"] = True
            await value.set(json.dumps(stats))

    def _is_shortener(self, host: str) -> bool:
        """Return ``True`` when ``host`` is a known link-shortening domain."""
        labels = host.lower().split(".")
        for i in range(len(labels)):
            if ".".join(labels[i:]) in self._shortener_domains:
                return True
        return False

    async def _expand_url(self, url: str) -> str:
        """
        Follow redirects manually and return the final URL.

        Returns ``url`` itself when expansion fails at any point, so callers
        can still check the original address.  Results are cached per shortener.
        """
        cached = self._expansion_cache.get(url)
        if cached is not None and cached[1] > time.monotonic():
            return cached[0]

        current = url
        for _ in range(MAX_EXPANSION_HOPS):
            try:
                async with self._http.get(
                    current,
                    allow_redirects=False,
                    timeout=aiohttp.ClientTimeout(total=EXPANSION_TIMEOUT),
                    headers={"User-Agent": BROWSER_UA},
                ) as resp:
                    location = resp.headers.get("Location")
                    if resp.status not in REDIRECT_STATUSES or not location:
                        break
                    # ``urljoin`` also resolves relative ``Location`` values.
                    candidate = urllib.parse.urljoin(current, location)
                    if urllib.parse.urlparse(candidate).scheme not in {"http", "https"}:
                        break
                    current = candidate
            except (aiohttp.ClientError, asyncio.TimeoutError):
                break

        self._expansion_cache[url] = (current, time.monotonic() + EXPANSION_TTL)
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
        if not await self.ensure_api_key(ctx):
            return

        state = "enabled" if await self._toggle_flag(ctx.guild, "enabled") else "disabled"
        await ctx.send(f"LinkGuardian is now {state}.")
        log.info("LinkGuardian toggled to %s for guild %s", state, ctx.guild.id)

    @linkguardian.command(name="reset")
    @checks.admin_or_permissions(manage_guild=True)
    async def reset_settings(self, ctx: commands.Context) -> None:
        """Reset LinkGuardian settings to default."""
        await self.config.guild(ctx.guild).clear()
        await ctx.send("LinkGuardian settings have been reset to default.")

    @linkguardian.command(name="status")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_status(self, ctx: commands.Context) -> None:
        """Show the current status of LinkGuardian settings."""
        await ctx.send(embed=await self._get_status_embed(ctx.guild))

    @linkguardian.group(name="top", invoke_without_command=True)
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_top(self, ctx: commands.Context, limit: int = 10) -> None:
        """
        Show the most frequently posted links in this server.

        Counts every host LinkGuardian has seen while enabled and link
        tracking is on.  ``limit`` is between 1 and 25.
        """
        limit = max(1, min(limit, 25))
        stats = self._parse_link_hits(await self.config.guild(ctx.guild).link_hits())
        if not stats:
            await ctx.send("No links have been tracked yet.")
            return

        ranked = sorted(
            stats.items(),
            key=lambda kv: (kv[1].get("count", 0), kv[1].get("last_seen", 0)),
            reverse=True,
        )[:limit]

        lines = []
        for idx, (host, entry) in enumerate(ranked, start=1):
            count = entry.get("count", 0)
            hits = f"{count} hit" if count == 1 else f"{count} hits"
            last_seen = entry.get("last_seen")
            recent = f" · last seen <t:{int(last_seen)}:R>" if last_seen else ""
            flagged = " · ⚠️ flagged" if entry.get("flagged") else ""
            lines.append(f"**{idx}.** `{host}` — {hits}{recent}{flagged}")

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
        await self.config.guild(ctx.guild).link_hits.clear()
        await ctx.send("LinkGuardian link statistics have been cleared.")

    @linkguardian.group(name="set")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_setgroup(self, ctx: commands.Context) -> None:
        """Set various configurations for LinkGuardian."""

    @linkguardian_setgroup.command(name="debug")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_debug(self, ctx: commands.Context) -> None:
        """Toggle debugging logs."""
        state = "enabled" if await self._toggle_flag(ctx.guild, "debug") else "disabled"
        await ctx.send(f"LinkGuardian debug logging is now {state}.")

    @linkguardian_setgroup.command(name="dmuser")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_dmuser(self, ctx: commands.Context) -> None:
        """Enable/Disable Sending DM Notifications to the User."""
        dmuser = await self._toggle_flag(ctx.guild, "dmuser")
        await ctx.send(
            f"LinkGuardian {'will' if dmuser else 'will not'} send a DM to the user when triggered."
        )

    @linkguardian_setgroup.command(name="expand")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_expand(self, ctx: commands.Context) -> None:
        """Enable/Disable expanding shortened links before checking them."""
        expand = await self._toggle_flag(ctx.guild, "expand_links")
        await ctx.send(
            f"LinkGuardian {'will' if expand else 'will not'} expand shortened links "
            "before checking them."
        )

    @linkguardian_setgroup.command(name="tls")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_tls(self, ctx: commands.Context) -> None:
        """
        Enable/Disable TLS certificate checks on URL checks.

        When enabled, every HTTPS URL is validated for a trusted certificate
        chain, a hostname (SNI) match and a valid (unexpired) certificate.
        """
        tls_checks = await self._toggle_flag(ctx.guild, "tls_checks")
        await ctx.send(
            f"LinkGuardian {'will' if tls_checks else 'will not'} validate TLS certificates "
            "(trusted chain, hostname match, expiry) when checking HTTPS links."
        )

    @linkguardian_setgroup.command(name="tracking")
    @checks.admin_or_permissions(manage_guild=True)
    async def linkguardian_tracking(self, ctx: commands.Context) -> None:
        """Enable/Disable tracking link hits per server for the ``top`` command."""
        track = await self._toggle_flag(ctx.guild, "track_links")
        await ctx.send(
            "LinkGuardian "
            f"{'will' if track else 'will not'} track link hits for `[p]linkguardian top`."
        )

    @linkguardian_setgroup.command(name="exclude")
    @checks.admin_or_permissions(manage_guild=True)
    async def exclude_roles(self, ctx: commands.Context, *roles: discord.Role) -> None:
        """Exclude or include the given roles from link checking."""
        excluded = await self.config.guild(ctx.guild).excluded_roles()
        for role in roles:
            if role.id in excluded:
                excluded.remove(role.id)
            else:
                excluded.append(role.id)
        await self.config.guild(ctx.guild).excluded_roles.set(excluded)

        role_list = "\n".join(f"- {ctx.guild.get_role(r).name}" for r in excluded) or "None"
        await ctx.send(f"The following roles have been excluded from LinkGuardian:\n{role_list}")

    @linkguardian_setgroup.command(name="modlog")
    @checks.admin_or_permissions(manage_guild=True)
    async def set_modlog_channel(self, ctx: commands.Context, channel: discord.TextChannel) -> None:
        """Set the modlog channel where moderation actions like bans will be logged."""
        await self.config.guild(ctx.guild).modlog_channel.set(channel.id)
        await ctx.send(f"Modlog channel set to: {channel.mention}")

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

    @linkguardian_setgroup.command(name="reportschannel")
    @checks.admin_or_permissions(manage_guild=True)
    async def set_reports_channel(self, ctx: commands.Context, channel: discord.TextChannel) -> None:
        """Set the channel where reports will be sent."""
        await self.config.guild(ctx.guild).report_channel.set(channel.id)
        await ctx.send(f"Reports channel set to: {channel.mention}")

    @linkguardian_setgroup.command(name="threshold")
    @checks.admin_or_permissions(manage_guild=True)
    async def set_threshold(self, ctx: commands.Context, threshold: int) -> None:
        """Set the threshold of number of malicious returns before taking action."""
        if threshold <= 0:
            await ctx.send("Please provide a non‑negative number value for the threshold.")
            return

        try:
            await self.config.guild(ctx.guild).threshold.set(threshold)
            await ctx.send(f"VirusTotal threshold set to {threshold} positive returns")
        except Exception:  # pragma: no cover – defensive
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
            name="Expand short links",
            value=self._status_text(cfg["expand_links"]),
            inline=False,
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
            name="Tracked hosts",
            value=str(len(self._parse_link_hits(cfg["link_hits"]))),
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
            return

        try:
            await member.send(embed=embed)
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
        except discord.Forbidden:
            log.warning("Missing permissions to send to reports channel %s", channel_id)
        except discord.HTTPException as exc:
            log.warning("Failed to send report embed to channel %s: %s", channel_id, exc)

    # ----------------------------------------------------------------
    #  Core link-checking logic
    # ----------------------------------------------------------------
    async def _get_vt_attributes(
        self, guild: discord.Guild, url: str, headers: Dict[str, str]
    ) -> Optional[JSONDict]:
        """
        Fetch the VirusTotal ``attributes`` object for a URL/IP; ``None`` on failure.

        A 404 means the report is not available yet because the scan has not
        completed, so the lookup is retried up to ``VT_SCAN_MAX_ATTEMPTS``
        times with ``VT_SCAN_RETRY_DELAY`` seconds between attempts.  Each
        retry still consumes the guild's shared request budget.
        """
        timeout = aiohttp.ClientTimeout(total=10)
        for attempt in range(1, VT_SCAN_MAX_ATTEMPTS + 1):
            async with self._http.get(url, headers=headers, timeout=timeout) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if attempt > 1:
                        await self._debug(guild, f"VirusTotal report ready on attempt {attempt}.")
                    return data.get("data", {}).get("attributes", {})
                if resp.status != 404 or attempt == VT_SCAN_MAX_ATTEMPTS:
                    log.error(
                        "VirusTotal request failed with status %s "
                        "(url=%s, attempts=%s)",
                        resp.status,
                        url,
                        attempt,
                    )
                    return None
            if await self._rate_limited(guild):
                log.warning(
                    "API rate limit exceeded for guild %s – abandoning VT retry.", guild.id
                )
                return None
            await self._debug(
                guild,
                f"VirusTotal report not ready (404) – retry {attempt + 1}/"
                f"{VT_SCAN_MAX_ATTEMPTS} in {VT_SCAN_RETRY_DELAY}s",
            )
            await asyncio.sleep(VT_SCAN_RETRY_DELAY)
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
        connectivity problems.
        """
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        if parsed.scheme != "https" or not host or _IP_REGEX.fullmatch(host):
            return None

        context = ssl.create_default_context()
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host, parsed.port or 443, ssl=context, server_hostname=host
                ),
                timeout=TLS_CHECK_TIMEOUT,
            )
        except ssl.SSLCertVerificationError as exc:
            log.debug("TLS validation failed for %s: %s", host, exc)
            return self._classify_tls_error(exc)
        except (ssl.SSLError, OSError, asyncio.TimeoutError):
            log.debug("TLS check skipped for %s – no usable TLS endpoint.", host)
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
        if not addresses:
            return
        await self._debug(guild, f"Addresses found: {addresses}")

        if cfg["track_links"]:
            await self._record_links(guild, addresses)

        headers = {"x-apikey": api_key}
        for raw in addresses:
            host = urllib.parse.urlparse(raw).hostname or raw

            # Shorteners must be unpacked before checking.  A denylisted
            # shortener still blocks without fetching, but a trusted shortener
            # must not vouch for whatever destination it redirects to.
            if self._is_shortener(host):
                known = self._lookup_trust_list(host)
                if known is not None and known[1]:
                    log.info("%s matches denylisted %s, blocking...", host, known[0])
                    await self.handle_bad_link(guild, message, 1, 0, 1, host, ["Denylist"], [])
                    continue
                if cfg["expand_links"]:
                    expanded = await self._expand_url(raw)
                    await self._debug(guild, f"Expanded {raw} -> {expanded}")
                    raw = expanded

            if not await self._check_address(guild, message, raw, headers, cfg):
                return

    async def _check_address(
        self,
        guild: discord.Guild,
        message: discord.Message,
        raw: str,
        headers: Dict[str, str],
        cfg: JSONDict,
    ) -> bool:
        """
        Run trust-list and VirusTotal checks for a single URL or IP.

        Returns ``False`` when the guild's VirusTotal request budget is
        exhausted and no further addresses should be checked.
        """
        await self._debug(guild, f"Checking address: {raw}")
        host = urllib.parse.urlparse(raw).hostname or raw

        # Allow/deny list hit – no API request needed.
        known = self._lookup_trust_list(host)
        if known is not None:
            matched_entry, is_blocked = known
            if is_blocked:
                log.info("%s matches denylisted %s, blocking...", host, matched_entry)
                await self.handle_bad_link(guild, message, 1, 0, 1, host, ["Denylist"], [])
            else:
                log.info("%s matches allowlisted %s, allowing...", host, matched_entry)
            return True

        # TLS validation runs before VirusTotal so a broken certificate blocks
        # without consuming the guild's limited request budget.
        if cfg["tls_checks"]:
            tls_issue = await self._check_tls_certificate(raw)
            if tls_issue is not None:
                log.info("%s failed TLS validation (%s), blocking...", host, tls_issue)
                await self._debug(guild, f"TLS validation failure for {raw}: {tls_issue}")
                await self.handle_bad_link(
                    guild, message, 1, 0, 1, host, [f"TLS: {tls_issue}"], []
                )
                return True

        if await self._rate_limited(guild):
            log.warning(
                "API rate limit exceeded for guild %s – skipping further VirusTotal checks.",
                guild.id,
            )
            return False

        if _IP_REGEX.fullmatch(host):
            scan_type = "ip"
            vt_url = f"{VIRUS_TOTAL_API}/ip_addresses/{host}"
        else:
            scan_type = "url"
            # VirusTotal normalizes URLs by dropping the fragment before computing
            # the object ID, so encode the fragment-less URL or the lookup 404s.
            # The API also expects a base64-url-safe representation without padding.
            clean = urllib.parse.urldefrag(raw)[0]
            log.info("CLEAN URL: %s", clean)
            encoded = base64.urlsafe_b64encode(clean.encode()).decode().rstrip("=")
            vt_url = f"{VIRUS_TOTAL_API}/urls/{encoded}"

        await self._debug(guild, f"VirusTotal request URL: {vt_url} (type={scan_type})")
        attributes = await self._get_vt_attributes(guild, vt_url, headers)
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
            )
        else:
            log.info("%s passed all checks, allowing...", host)

        self.seen_links[host] = is_bad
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
    ) -> None:
        """Create the report embed, apply punishment and notify the user/reports channel."""
        member = message.author
        cfg = await self.config.guild(guild).all()
        await self._mark_flagged(guild, link)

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

        if num_malicious >= 1 or num_suspicious > cfg["threshold"]:
            await self._apply_punishment(message, cfg, embed)

        await self._send_dm_to_user(member, embed)
        await self._send_to_reports_channel(guild, embed)

    async def _apply_punishment(
        self, message: discord.Message, cfg: JSONDict, embed: discord.Embed
    ) -> None:
        """Ban, role-jail or merely warn the member, then delete the offending message."""
        guild = message.guild
        member = message.author

        if cfg["punishment_action"] == "ban":
            await self._log_to_modlog(
                guild, member, reason="Malicious link detected", action_type="ban"
            )
            try:
                await guild.ban(member, reason="Malicious link detected")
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
                await member.remove_roles(
                    *[r for r in member.roles if r != guild.default_role]
                )
                if jail_role:
                    await member.add_roles(jail_role)
            except discord.Forbidden:
                log.warning(
                    "Missing permissions to modify roles for %s (%s)", member, member.id
                )
            except discord.HTTPException as exc:
                log.warning("Role modification failed for %s (%s): %s", member, member.id, exc)

        if not any(role.id in cfg["excluded_roles"] for role in member.roles):
            try:
                await message.delete()
            except discord.NotFound:
                log.debug("Message already deleted.")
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
        await self.check_links(after)
