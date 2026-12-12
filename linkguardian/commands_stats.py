"""``[p]linkguardian top`` and ``[p]linkguardian stats`` command groups."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Dict

import discord
from redbot.core import checks, commands

from .commands_config import ConfigCommandsMixin
from .constants import BLOCKLIST_SOURCES, JSONDict
from .logging_setup import _begin_action, log


class StatsCommandsMixin:
    """Commands exposing tracked link hits and aggregate scan statistics."""

    def _lists_updated_text(self, blocklist_meta: Dict[str, JSONDict]) -> str:
        """One line per list showing when it was last refreshed.

        Denylist lines carry the last successful fetch time recorded by the
        refresh loop; a source that has never been fetched falls back to its
        bundled seed note.  The allowlist is bundled and manually curated, so
        its bundled file's modification time is shown instead.
        """
        updated = self._allowlist_bundled_updated()
        allow = f"Allowlist: <t:{int(updated)}:R> (bundled)" if updated else "Allowlist: bundled"
        lines = [allow]
        for name in BLOCKLIST_SOURCES:
            fetched_at = blocklist_meta.get(name, {}).get("fetched_at")
            if isinstance(fetched_at, (int, float)):
                lines.append(f"`{name}`: <t:{int(fetched_at)}:R>")
            else:
                lines.append(f"`{name}`: never fetched (bundled seed)")
        return "\n".join(lines)

    @ConfigCommandsMixin.linkguardian.group(name="top", invoke_without_command=True)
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

    @ConfigCommandsMixin.linkguardian.group(name="stats", invoke_without_command=True)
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
        embed.add_field(
            name="Lists updated",
            value=self._lists_updated_text(await self._get_blocklist_meta()),
            inline=False,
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
