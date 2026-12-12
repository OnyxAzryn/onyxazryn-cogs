"""``[p]linkguardian`` configuration commands, shared command helpers and the
status embed builder."""

from __future__ import annotations

import time
from typing import Optional, Union

import discord
from redbot.core import checks, commands

from .constants import BLOCKLIST_SOURCES
from .logging_setup import _begin_action, log


class ConfigCommandsMixin:
    """Administrative commands: enable/reset/status and the ``set`` group."""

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
    #  Global blocklist commands
    #
    #  The upstream denylists are cog-wide, so these live outside the
    #  per-guild ``linkguardian`` group, are owner-only and work in DMs.
    # ----------------------------------------------------------------
    @commands.group(name="linkguardian-blocklist", aliases=["lgbl"])
    @checks.is_owner()
    async def linkguardian_blocklists(self, ctx: commands.Context) -> None:
        """Manage the upstream blocklists LinkGuardian fetches."""

    @linkguardian_blocklists.command(name="status")
    async def blocklist_status(self, ctx: commands.Context) -> None:
        """Show the refresh schedule and per-source fetch state."""
        _begin_action()
        meta = await self._get_blocklist_meta()
        interval = await self._blocklist_refresh_seconds()

        embed = discord.Embed(title="LinkGuardian Blocklists", color=discord.Color.blue())
        embed.add_field(
            name="Refresh interval",
            value=f"{interval / 3600:.1f}h (sources older than this are re-fetched)",
            inline=False,
        )
        for name, source in BLOCKLIST_SOURCES.items():
            entry = meta.get(name, {})
            error = entry.get("error")
            status = f"❌ last refresh failed: {error}" if error else "✅ OK"
            embed.add_field(
                name=name,
                value=(
                    f"{entry.get('entries', 0)} entries · fetched "
                    f"{self._format_age(entry.get('fetched_at'))} · {status}"
                ),
                inline=False,
            )
        embed.add_field(
            name="Active in memory",
            value=f"Allowlist: {self._allow_count} · Denylist: {self._deny_count}",
            inline=False,
        )
        embed.set_footer(text=f"Cache: {self._blocklist_cache_dir()}")
        await ctx.send(embed=embed)

    @linkguardian_blocklists.command(name="update")
    async def blocklist_update(self, ctx: commands.Context) -> None:
        """Force an immediate refresh of every upstream blocklist."""
        _begin_action()
        await ctx.send("Refreshing upstream blocklists…")
        results = await self._refresh_blocklists(list(BLOCKLIST_SOURCES))
        labels = {
            "updated": "updated",
            "unchanged": "unchanged (upstream 304)",
            "failed": "failed – previous copy kept",
        }
        lines = [f"- `{name}`: {labels.get(status, status)}" for name, status in results.items()]
        await ctx.send(
            f"Blocklist refresh complete – {self._deny_count} denylist entries active.\n"
            + "\n".join(lines)
        )
        log.info("Blocklists manually refreshed by %s: %s", ctx.author, results)

    @linkguardian_blocklists.command(name="interval")
    async def blocklist_interval(
        self, ctx: commands.Context, hours: Optional[int] = None
    ) -> None:
        """Show or set how often the blocklists are refreshed (1–168 hours)."""
        _begin_action()
        if hours is None:
            interval = await self._blocklist_refresh_seconds()
            await ctx.send(f"Blocklists refresh every {interval / 3600:.1f} hours.")
            return
        if not 1 <= hours <= 168:
            await ctx.send("Please provide a whole number of hours between 1 and 168.")
            return
        await self.config.blocklist_refresh_interval.set(hours * 3600)
        await ctx.send(f"Blocklists will now refresh every {hours} hour(s).")
        log.info("Blocklist refresh interval set to %s h by %s", hours, ctx.author)

    # ----------------------------------------------------------------
    #  Status embed builder
    # ----------------------------------------------------------------
    @staticmethod
    def _status_text(value: bool) -> str:
        return "✅ Enabled" if value else "❌ Disabled"

    @staticmethod
    def _format_age(value: Optional[Union[int, float]]) -> str:
        """Humanised ``x ago`` for a unix timestamp (``never`` when unset)."""
        if not isinstance(value, (int, float)):
            return "never"
        secs = max(0, int(time.time() - value))
        days, rem = divmod(secs, 86400)
        hours, rem = divmod(rem, 3600)
        if days:
            return f"{days}d {hours}h ago"
        if hours:
            return f"{hours}h {rem // 60}m ago"
        return f"{rem // 60}m ago"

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
