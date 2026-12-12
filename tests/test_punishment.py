"""Tests for bad-link reporting, punishment application and notifications."""

from __future__ import annotations

import unittest
from unittest import mock

import discord
import linkguardian.linkguardian as lg
from tests.helpers import CogTestCase, make_cfg, make_role


class HandleBadLinkTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.apply_punishment = mock.patch.object(
            self.cog, "_apply_punishment", mock.AsyncMock()
        ).start()
        self.modlog = mock.AsyncMock()
        mock.patch.object(lg.modlog, "create_case", self.modlog).start()
        self.addCleanup(mock.patch.stopall)
        self.preload()

    def call(self, malicious=1, suspicious=0, total=10, link="http://evil.example/x", **kwargs):
        engines = kwargs.pop("malicious_engines", ["Avast"])
        suspicious_engines = kwargs.pop("suspicious_engines", [])
        self.run_async(
            self.cog.handle_bad_link(
                self.guild,
                self.message,
                malicious,
                suspicious,
                total,
                link,
                engines,
                suspicious_engines,
                **kwargs,
            )
        )

    def test_marks_flagged_and_counts_threat(self):
        self.call(block_reason="denylist")
        self.flush_hits()
        entry = self.hits_storage()["evil.example"]
        self.assertTrue(entry["flagged"])
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["threats_found"], 1)
        self.assertEqual(stats["block_reasons"]["denylist"], 1)

    def test_threat_not_counted_when_tracking_disabled(self):
        self.preload(track_links=False)
        self.call()
        self.assertIsNone(self.dump("scan_stats"))

    def test_embed_contents(self):
        self.call(malicious=3, suspicious=2, total=70)
        embed = self.sent_embed(self.member.send)
        self.assertEqual(embed.title, "Malicious and Suspicious Link Found")
        self.assertIn("Found Malicious by: 3 of 70", embed.description)
        self.assertIn("Found Suspicious by: 2 of 70", embed.description)
        self.assertEqual(self.field(embed, "Link"), "http://evil.example/x")
        self.assertIn("Avast", self.field(embed, "Malicious Engines"))
        self.assertEqual(self.field(embed, "Suspicious Engines"), "None")
        self.assertEqual(embed.footer["text"], "Total Scanners: 70")

    def test_forwarded_field_added(self):
        self.call(forwarded=True)
        embed = self.sent_embed(self.member.send)
        self.assertIn("Forwarded message", self.field(embed, "Delivered via"))

    def test_punishment_applied_for_malicious(self):
        self.call(malicious=1)
        self.apply_punishment.assert_awaited_once()

    def test_punishment_applied_when_suspicious_over_threshold(self):
        self.preload(threshold=1)
        self.call(malicious=0, suspicious=2)
        self.apply_punishment.assert_awaited_once()

    def test_punishment_applied_when_suspicious_at_threshold(self):
        self.preload(threshold=2)
        self.call(malicious=0, suspicious=2)
        self.apply_punishment.assert_awaited_once()
        self.member.send.assert_awaited_once()

    def test_no_punishment_when_suspicious_below_threshold(self):
        self.preload(threshold=2)
        self.call(malicious=0, suspicious=1)
        self.apply_punishment.assert_not_awaited()
        self.member.send.assert_awaited_once()

    def test_dm_disabled_skips_dm(self):
        self.preload(dmuser=False)
        self.call()
        self.member.send.assert_not_awaited()

    def test_dm_forbidden_swallowed(self):
        self.member.send.side_effect = discord.Forbidden
        self.call()  # must not raise
        self.member.send.assert_awaited_once()

    def test_report_channel_notified(self):
        report_channel = mock.MagicMock(name="reports")
        report_channel.send = mock.AsyncMock()
        self.preload(report_channel=11)
        self.guild.get_channel = mock.MagicMock(
            side_effect=lambda cid: report_channel if cid == 11 else None
        )
        self.call()
        report_channel.send.assert_awaited_once()

    def test_report_channel_forbidden_swallowed(self):
        report_channel = mock.MagicMock(name="reports")
        report_channel.send = mock.AsyncMock(side_effect=discord.Forbidden)
        self.preload(report_channel=11)
        self.guild.get_channel = mock.MagicMock(
            side_effect=lambda cid: report_channel if cid == 11 else None
        )
        self.call()  # must not raise


class ApplyPunishmentBanTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.modlog = mock.AsyncMock()
        mock.patch.object(lg.modlog, "create_case", self.modlog).start()
        self.addCleanup(mock.patch.stopall)

    def test_ban_flow(self):
        cfg = make_cfg(punishment_action="ban", track_links=True)
        self.run_async(self.cog._apply_punishment(self.message, cfg, discord.Embed()))
        self.guild.ban.assert_awaited_once()
        self.assertEqual(self.modlog.await_args.kwargs["action_type"], "ban")
        self.message.delete.assert_awaited_once()
        self.assertEqual(self.parse_dump("scan_stats")["punishments"]["ban"], 1)

    def test_ban_forbidden_still_deletes_message(self):
        self.guild.ban.side_effect = discord.Forbidden
        cfg = make_cfg(punishment_action="ban", track_links=False)
        self.run_async(self.cog._apply_punishment(self.message, cfg, discord.Embed()))
        self.message.delete.assert_awaited_once()

    def test_ban_http_exception_swallowed(self):
        self.guild.ban.side_effect = discord.HTTPException
        self.run_async(
            self.cog._apply_punishment(self.message, make_cfg(punishment_action="ban"), discord.Embed())
        )


class ApplyPunishmentJailTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.modlog = mock.AsyncMock()
        mock.patch.object(lg.modlog, "create_case", self.modlog).start()
        self.addCleanup(mock.patch.stopall)

    def test_roles_swapped_for_jail_role(self):
        jail_role = make_role(7, "Jail")
        jail_channel = mock.MagicMock(name="jail-channel")
        jail_channel.name = "jail-text"
        self.guild.get_role = mock.MagicMock(side_effect=lambda rid: jail_role if rid == 7 else None)
        self.guild.get_channel = mock.MagicMock(
            side_effect=lambda cid: jail_channel if cid == 8 else None
        )
        embed = discord.Embed()
        cfg = make_cfg(punishment_action="punish", punishment_role=7, punishment_channel=8)

        self.run_async(self.cog._apply_punishment(self.message, cfg, embed))

        self.member.remove_roles.assert_awaited_once()
        removed = self.member.remove_roles.await_args.args
        self.assertEqual(removed, tuple(self.member.roles))
        self.member.add_roles.assert_awaited_once_with(jail_role)
        self.assertEqual(self.modlog.await_args.kwargs["action_type"], "softban")
        self.assertIn("Alert!", [f["name"] for f in embed.fields])
        self.message.delete.assert_awaited_once()

    def test_jail_role_stats_label(self):
        cfg = make_cfg(punishment_action="punish", punishment_role=7, punishment_channel=8)
        self.run_async(self.cog._apply_punishment(self.message, cfg, discord.Embed()))
        stats = self.parse_dump("scan_stats")
        self.assertEqual(stats["punishments"]["jail"], 1)
        self.assertEqual(stats["actions_taken"], 1)


class ApplyPunishmentWarnTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.modlog = mock.AsyncMock()
        mock.patch.object(lg.modlog, "create_case", self.modlog).start()
        self.addCleanup(mock.patch.stopall)

    def test_warn_only_deletes_message(self):
        cfg = make_cfg(punishment_action="warn")
        self.run_async(self.cog._apply_punishment(self.message, cfg, discord.Embed()))
        self.guild.ban.assert_not_awaited()
        self.member.add_roles.assert_not_awaited()
        self.message.delete.assert_awaited_once()
        self.assertEqual(self.parse_dump("scan_stats")["punishments"]["warn"], 1)

    def test_excluded_role_keeps_message(self):
        cfg = make_cfg(punishment_action="warn", excluded_roles=[5])
        self.run_async(self.cog._apply_punishment(self.message, cfg, discord.Embed()))
        self.message.delete.assert_not_awaited()

    def test_delete_forbidden_swallowed(self):
        self.message.delete.side_effect = discord.Forbidden
        self.run_async(
            self.cog._apply_punishment(self.message, make_cfg(punishment_action="warn"), discord.Embed())
        )


class SendDmAndReportChannelTests(CogTestCase):
    def test_dm_sent_when_enabled(self):
        self.preload(dmuser=True)
        self.run_async(self.cog._send_dm_to_user(self.member, discord.Embed()))
        self.member.send.assert_awaited_once()

    def test_dm_skipped_when_disabled(self):
        self.preload(dmuser=False)
        self.run_async(self.cog._send_dm_to_user(self.member, discord.Embed()))
        self.member.send.assert_not_awaited()

    def test_report_channel_unset_skips(self):
        self.preload(report_channel=None)
        channel = mock.MagicMock()
        channel.send = mock.AsyncMock()
        self.guild.get_channel = mock.MagicMock(return_value=channel)
        self.run_async(self.cog._send_to_reports_channel(self.guild, discord.Embed()))
        channel.send.assert_not_awaited()

    def test_report_channel_missing_skips(self):
        self.preload(report_channel=11)
        self.guild.get_channel = mock.MagicMock(return_value=None)
        self.run_async(self.cog._send_to_reports_channel(self.guild, discord.Embed()))

    def test_report_http_exception_swallowed(self):
        channel = mock.MagicMock()
        channel.send = mock.AsyncMock(side_effect=discord.HTTPException)
        self.preload(report_channel=11)
        self.guild.get_channel = mock.MagicMock(return_value=channel)
        self.run_async(self.cog._send_to_reports_channel(self.guild, discord.Embed()))


class LogToModlogTests(CogTestCase):
    def setUp(self):
        super().setUp()
        self.modlog = mock.AsyncMock()
        mock.patch.object(lg.modlog, "create_case", self.modlog).start()
        self.addCleanup(mock.patch.stopall)

    def test_case_created_and_embed_sent(self):
        channel = mock.MagicMock()
        channel.send = mock.AsyncMock()
        self.preload(modlog_channel=12)
        self.guild.get_channel = mock.MagicMock(return_value=channel)
        self.run_async(self.cog._log_to_modlog(self.guild, self.member, "testing", "ban"))
        self.modlog.assert_awaited_once()
        embed = self.sent_embed(channel.send)
        self.assertEqual(embed.title, "User Moderation")
        self.assertIn("testing", embed.description)

    def test_modlog_failure_swallowed(self):
        self.modlog.side_effect = RuntimeError("modlog down")
        self.preload(modlog_channel=None)
        self.run_async(self.cog._log_to_modlog(self.guild, self.member, "reason"))

    def test_channel_forbidden_swallowed(self):
        channel = mock.MagicMock()
        channel.send = mock.AsyncMock(side_effect=discord.Forbidden)
        self.preload(modlog_channel=12)
        self.guild.get_channel = mock.MagicMock(return_value=channel)
        self.run_async(self.cog._log_to_modlog(self.guild, self.member, "reason"))


class DetermineMalSusTests(CogTestCase):
    def test_both(self):
        title, description = self.run_async(self.cog.determine_mal_sus(5, 3, 10))
        self.assertEqual(title, "Malicious and Suspicious Link Found")
        self.assertIn("Found Malicious by: 5 of 10", description)
        self.assertIn("Found Suspicious by: 3 of 10", description)

    def test_malicious_only(self):
        title, description = self.run_async(self.cog.determine_mal_sus(5, 0, 10))
        self.assertEqual(title, "Malicious Link Found")
        self.assertEqual(description, "Found Malicious by: 5 of 10 virus scanners")

    def test_suspicious_only(self):
        title, description = self.run_async(self.cog.determine_mal_sus(0, 3, 10))
        self.assertEqual(title, "Suspicious Link Found")
        self.assertEqual(description, "Found Suspicious by: 3 of 10 virus scanners")

    def test_clean(self):
        title, description = self.run_async(self.cog.determine_mal_sus(0, 0, 10))
        self.assertEqual(title, "Link Found")
        self.assertEqual(description, "No malicious or suspicious detections.")


if __name__ == "__main__":
    unittest.main()
