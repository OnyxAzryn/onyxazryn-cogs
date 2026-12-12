"""Bad-link reporting: embed construction, modlog cases, DM/report channels and
punishment application."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import List, Tuple

import discord
from redbot.core import modlog

from .constants import JSONDict
from .logging_setup import log


class ReportingMixin:
    """Turns a bad-link verdict into the report embed, punishment and notifications."""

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
