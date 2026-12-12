"""Tests for the command surface, listeners and cog lifecycle hooks."""

from __future__ import annotations

import json
import unittest
from unittest import mock

from tests.helpers import CogTestCase, make_message, make_role


class EnsureApiKeyTests(CogTestCase):
    def test_key_present(self):
        self.assertTrue(self.run_async(self.cog.ensure_api_key(self.ctx)))
        self.ctx.send.assert_not_awaited()

    def test_key_missing(self):
        self.bot.get_shared_api_tokens = mock.AsyncMock(return_value={})
        self.assertFalse(self.run_async(self.cog.ensure_api_key(self.ctx)))
        self.assertIn("VirusTotal API Missing", self.ctx.send.await_args.args[0])


class ToggleFlagTests(CogTestCase):
    def test_flips_value(self):
        self.assertTrue(self.run_async(self.cog._toggle_flag(self.guild, "debug")))
        self.assertTrue(self.dump("debug"))
        self.assertFalse(self.run_async(self.cog._toggle_flag(self.guild, "debug")))
        self.assertFalse(self.dump("debug"))


class EnableAndResetTests(CogTestCase):
    def test_enable_reports_state(self):
        self.run_async(self.cog.linkguardian_toggle(self.ctx))
        self.assertTrue(self.dump("enabled"))
        self.assertEqual(
            self.ctx.send.await_args.args[0], "LinkGuardian is now enabled."
        )

    def test_enable_requires_api_key(self):
        self.bot.get_shared_api_tokens = mock.AsyncMock(return_value={})
        self.run_async(self.cog.linkguardian_toggle(self.ctx))
        self.assertIsNone(self.dump("enabled"))
        self.assertIn("VirusTotal API Missing", self.ctx.send.await_args.args[0])

    def test_disable_after_enable(self):
        self.run_async(self.cog.linkguardian_toggle(self.ctx))
        self.run_async(self.cog.linkguardian_toggle(self.ctx))
        self.assertEqual(self.ctx.send.await_args.args[0], "LinkGuardian is now disabled.")

    def test_reset_clears_store(self):
        self.preload(enabled=True, threshold=7)
        self.preload_hits({"a.example": {"count": 1, "last_seen": 1}})
        self.run_async(self.cog.reset_settings(self.ctx))
        self.assertIsNone(self.dump("enabled"))
        self.assertEqual(self.hits_storage(), {})
        self.assertIn("reset to default", self.ctx.send.await_args.args[0])


class SettingToggleCommandTests(CogTestCase):
    CASES = {
        # method -> (config key, value after flipping the default, message fragment)
        "linkguardian_debug": ("debug", True, "debug logging is now enabled"),
        "linkguardian_dmuser": ("dmuser", False, "will not send a DM"),
        "linkguardian_expand": ("expand_links", False, "will not follow redirect chains"),
        "linkguardian_tls": ("tls_checks", False, "will not validate TLS certificates"),
        "linkguardian_tracking": ("track_links", False, "will not track link hits"),
        "linkguardian_forwards": ("scan_forwards", False, "will not scan links inside forwarded"),
    }

    def test_defaults_are_flipped_and_reported(self):
        for method_name, (key, expected_value, expected_text) in self.CASES.items():
            with self.subTest(method_name):
                method = getattr(self.cog, method_name)
                ctx = mock.MagicMock()
                ctx.guild = self.guild
                ctx.send = mock.AsyncMock()
                self.run_async(method(ctx))
                self.assertEqual(self.dump(key), expected_value)
                self.assertIn(expected_text, ctx.send.await_args.args[0])


class ExcludeRolesCommandTests(CogTestCase):
    def test_add_then_remove_role(self):
        role = make_role(5, "Trusted")
        self.guild.get_role = mock.MagicMock(return_value=role)

        self.run_async(self.cog.exclude_roles(self.ctx, role))
        self.assertEqual(self.dump("excluded_roles"), [5])
        self.assertIn("- Trusted", self.ctx.send.await_args.args[0])

        self.run_async(self.cog.exclude_roles(self.ctx, role))
        self.assertEqual(self.dump("excluded_roles"), [])


class ChannelSetterCommandTests(CogTestCase):
    def test_modlog_channel(self):
        channel = mock.MagicMock()
        channel.id = 12
        channel.mention = "<#12>"
        self.run_async(self.cog.set_modlog_channel(self.ctx, channel))
        self.assertEqual(self.dump("modlog_channel"), 12)
        self.assertIn("Modlog channel set to: <#12>", self.ctx.send.await_args.args[0])

    def test_reports_channel(self):
        channel = mock.MagicMock()
        channel.id = 11
        channel.mention = "<#11>"
        self.run_async(self.cog.set_reports_channel(self.ctx, channel))
        self.assertEqual(self.dump("report_channel"), 11)
        self.assertIn("Reports channel set to: <#11>", self.ctx.send.await_args.args[0])


class SetPunishmentCommandTests(CogTestCase):
    def test_invalid_action(self):
        self.run_async(self.cog.set_punishment(self.ctx, "nuke"))
        self.assertIn("Invalid action", self.ctx.send.await_args.args[0])
        self.assertIsNone(self.dump("punishment_action"))

    def test_punish_requires_role_and_channel(self):
        self.run_async(self.cog.set_punishment(self.ctx, "punish"))
        self.assertIn("Please specify the role and channel", self.ctx.send.await_args.args[0])

    def test_ban(self):
        self.run_async(self.cog.set_punishment(self.ctx, "BAN"))
        self.assertEqual(self.dump("punishment_action"), "ban")
        self.assertIsNone(self.dump("punishment_role"))
        self.assertIn("banned", self.ctx.send.await_args.args[0])

    def test_punish(self):
        role = make_role(7, "Jail")
        channel = mock.MagicMock()
        channel.id = 8
        channel.name = "jail-text"
        self.run_async(self.cog.set_punishment(self.ctx, "punish", role, channel))
        self.assertEqual(self.dump("punishment_role"), 7)
        self.assertEqual(self.dump("punishment_channel"), 8)
        self.assertIn("Jail", self.ctx.send.await_args.args[0])

    def test_warn(self):
        self.run_async(self.cog.set_punishment(self.ctx, "warn"))
        self.assertEqual(self.dump("punishment_action"), "warn")
        self.assertIn("informed only", self.ctx.send.await_args.args[0])


class SetThresholdCommandTests(CogTestCase):
    def test_rejects_non_positive(self):
        self.run_async(self.cog.set_threshold(self.ctx, 0))
        self.assertIn("number value for the threshold", self.ctx.send.await_args.args[0])
        self.assertIsNone(self.dump("threshold"))

    def test_accepts_positive(self):
        self.run_async(self.cog.set_threshold(self.ctx, 3))
        self.assertEqual(self.dump("threshold"), 3)
        self.assertIn("3 positive returns", self.ctx.send.await_args.args[0])


class TopCommandTests(CogTestCase):
    def test_empty(self):
        self.run_async(self.cog.linkguardian_top(self.ctx))
        self.assertEqual(
            self.ctx.send.await_args.args[0], "No links have been tracked yet."
        )

    def test_ranking_and_footer(self):
        self.preload_hits(
            {
                "a.example": {"count": 5, "last_seen": 123},
                "b.example": {"count": 2, "last_seen": 120},
                "c.example": {"count": 9, "last_seen": 110},
            }
        )
        self.run_async(self.cog.linkguardian_top(self.ctx))
        embed = self.sent_embed(self.ctx.send)
        self.assertEqual(embed.title, "Top 3 link hits")
        lines = embed.description.split("\n")
        self.assertIn("c.example", lines[0])
        self.assertIn("a.example", lines[1])
        self.assertIn("b.example", lines[2])
        self.assertEqual(embed.footer["text"], "3 hosts tracked · 16 total hits")

    def test_limit_applied(self):
        self.preload_hits(
            {f"h{i}.example": {"count": i, "last_seen": i} for i in range(1, 6)}
        )
        self.run_async(self.cog.linkguardian_top(self.ctx, 2))
        embed = self.sent_embed(self.ctx.send)
        self.assertEqual(embed.title, "Top 2 link hits")
        self.assertEqual(len(embed.description.split("\n")), 2)

    def test_limit_clamped_to_one(self):
        self.preload_hits({"a.example": {"count": 1, "last_seen": 1}})
        self.run_async(self.cog.linkguardian_top(self.ctx, 0))
        self.assertEqual(self.sent_embed(self.ctx.send).title, "Top 1 link hits")

    def test_top_reflects_buffered_hits(self):
        self.preload_hits({"stored.example": {"count": 1, "last_seen": 1}})
        self.run_async(
            self.cog._record_links(self.guild, {"stored.example", "pending.example"})
        )
        self.run_async(self.cog.linkguardian_top(self.ctx))
        embed = self.sent_embed(self.ctx.send)
        # 2 stored+buffered for stored.example outranks the pending single hit.
        self.assertIn("stored.example", embed.description.splitlines()[0])
        self.assertIn("pending.example", embed.description)

    def test_clear(self):
        self.preload_hits({"a.example": {"count": 1, "last_seen": 1}})
        self.run_async(self.cog._record_links(self.guild, {"buffered.example"}))
        self.run_async(self.cog.linkguardian_top_clear(self.ctx))
        self.assertEqual(self.hits_storage(), {})
        self.assertEqual(self.pending_hits(), {})
        self.assertIn("cleared", self.ctx.send.await_args.args[0])


class StatsCommandTests(CogTestCase):
    def test_empty(self):
        self.run_async(self.cog.linkguardian_stats(self.ctx))
        self.assertEqual(
            self.ctx.send.await_args.args[0],
            "No LinkGuardian statistics have been recorded yet.",
        )

    def test_embed_fields(self):
        self.preload(
            scan_stats=json.dumps(
                {
                    "since": 1000,
                    "messages_scanned": 12,
                    "links_scanned": 30,
                    "links_expanded": 4,
                    "threats_found": 3,
                    "actions_taken": 2,
                    "block_reasons": {"denylist": 1, "tls": 1, "virustotal": 1},
                    "punishments": {"ban": 1, "jail": 0, "warn": 1},
                }
            ),
        )
        self.preload_hits(
            {
                "flagged.example": {"count": 2, "last_seen": 5, "flagged": True},
                "ok.example": {"count": 1, "last_seen": 4},
            }
        )
        self.run_async(self.cog.linkguardian_stats(self.ctx))
        embed = self.sent_embed(self.ctx.send)
        self.assertEqual(self.field(embed, "Messages scanned"), "12")
        self.assertEqual(self.field(embed, "Links scanned"), "30")
        self.assertEqual(self.field(embed, "Threats found"), "3")
        self.assertEqual(self.field(embed, "Threat rate"), "10.0%")
        self.assertEqual(self.field(embed, "Flagged hosts"), "1")
        blocked_by = self.field(embed, "Blocked by")
        self.assertIn("Denylist: 1", blocked_by)
        self.assertIn("TLS failures: 1", blocked_by)
        self.assertIn("VirusTotal: 1", blocked_by)

    def test_unknown_lists_only_off_list_hosts(self):
        self.preload_hits(
            {
                "example.com": {"count": 1, "last_seen": 1},
                "bit.ly": {"count": 9, "last_seen": 9},
                "random.example.org": {"count": 3, "last_seen": 2},
            }
        )
        self.run_async(self.cog.linkguardian_stats_unknown(self.ctx))
        embed = self.sent_embed(self.ctx.send)
        self.assertEqual(embed.title, "Seen off-list hosts (1)")
        self.assertIn("random.example.org", embed.description)
        self.assertNotIn("bit.ly", embed.description)

    def test_unknown_all_known(self):
        self.preload_hits({"example.com": {"count": 1, "last_seen": 1}})
        self.run_async(self.cog.linkguardian_stats_unknown(self.ctx))
        self.assertEqual(
            self.ctx.send.await_args.args[0],
            "Every tracked host matches a bundled list.",
        )

    def test_reset(self):
        self.preload(scan_stats=json.dumps({"messages_scanned": 1}))
        self.run_async(self.cog.linkguardian_stats_reset(self.ctx))
        self.assertIsNone(self.dump("scan_stats"))
        self.assertIn("reset", self.ctx.send.await_args.args[0])


class StatusEmbedTests(CogTestCase):
    def test_defaults(self):
        self.run_async(self.cog.linkguardian_status(self.ctx))
        embed = self.sent_embed(self.ctx.send)
        self.assertEqual(self.field(embed, "Link checking"), "❌ Disabled")
        self.assertEqual(self.field(embed, "VirusTotal API key"), "✅ Set")
        # The registered default is "Warn" (capitalised), which the status
        # builder maps to its "Ban" fallback – documented here as-is.
        self.assertEqual(self.field(embed, "Action upon detection"), "Ban")
        self.assertEqual(self.field(embed, "Reports channel"), "Not set")
        self.assertEqual(self.field(embed, "Threshold"), "1 virus scanning vendors")
        self.assertEqual(self.field(embed, "Excluded roles from link checking"), "None")

    def test_configured_punishment_and_roles(self):
        jail_role = make_role(7, "Jail")
        jail_channel = mock.MagicMock(name="jail-chan")
        jail_channel.name = "jail-text"
        excluded_role = make_role(5, "Trusted")
        self.guild.get_role = mock.MagicMock(
            side_effect=lambda rid: {7: jail_role, 5: excluded_role}.get(rid)
        )
        self.guild.get_channel = mock.MagicMock(
            side_effect=lambda cid: jail_channel if cid == 8 else None
        )
        self.preload(
            enabled=True,
            punishment_action="punish",
            punishment_role=7,
            punishment_channel=8,
            report_channel=8,
            excluded_roles=[5],
        )
        self.preload_hits({"a.example": {"count": 1, "last_seen": 1}})

        self.run_async(self.cog.linkguardian_status(self.ctx))
        embed = self.sent_embed(self.ctx.send)
        self.assertEqual(self.field(embed, "Link checking"), "✅ Enabled")
        self.assertEqual(
            self.field(embed, "Action upon detection"),
            "Punish them to `Jail` in `jail-text`",
        )
        self.assertEqual(self.field(embed, "Reports channel"), "jail-text")
        self.assertEqual(self.field(embed, "Tracked hosts"), "1")
        self.assertEqual(self.field(embed, "Excluded roles from link checking"), "Trusted")


class ListenerTests(CogTestCase):
    def test_on_message_delegates(self):
        with mock.patch.object(self.cog, "check_links", mock.AsyncMock()) as check:
            self.run_async(self.cog.on_message(self.message))
        check.assert_awaited_once_with(self.message)

    def test_edit_without_content_change_ignored(self):
        before = make_message(self.guild, self.member, content="same text")
        after = make_message(self.guild, self.member, content="same text")
        with mock.patch.object(self.cog, "check_links", mock.AsyncMock()) as check:
            self.run_async(self.cog.on_message_edit(before, after))
        check.assert_not_awaited()

    def test_edit_with_content_change_rescans(self):
        before = make_message(self.guild, self.member, content="old")
        after = make_message(self.guild, self.member, content="new http://x.example")
        with mock.patch.object(self.cog, "check_links", mock.AsyncMock()) as check:
            self.run_async(self.cog.on_message_edit(before, after))
        check.assert_awaited_once_with(after)


class LifecycleTests(CogTestCase):
    def test_migrates_legacy_dict_link_hits(self):
        legacy = {"evil.example": {"count": 1, "last_seen": 5}}
        self.preload(link_hits=legacy)
        self.run_async(self.cog._migrate_legacy_link_hits())
        self.assertEqual(self.hits_storage(), legacy)
        self.assertIsNone(self.dump("link_hits"))

    def test_migrates_legacy_json_string_link_hits(self):
        legacy = {"evil.example": {"count": 3, "last_seen": 5}}
        self.preload(link_hits=json.dumps(legacy))
        self.run_async(self.cog._migrate_legacy_link_hits())
        self.assertEqual(self.hits_storage(), legacy)
        self.assertIsNone(self.dump("link_hits"))

    def test_migration_keeps_fresh_custom_entries(self):
        self.preload_hits({"x.example": {"count": 9, "last_seen": 9}})
        self.preload(
            link_hits={"x.example": {"count": 1}, "y.example": {"count": 2, "last_seen": 1}}
        )
        self.run_async(self.cog._migrate_legacy_link_hits())
        hits = self.hits_storage()
        self.assertEqual(hits["x.example"]["count"], 9)
        self.assertEqual(hits["y.example"]["count"], 2)

    def test_migration_drops_malformed_legacy_value(self):
        self.preload(link_hits="not json")
        self.run_async(self.cog._migrate_legacy_link_hits())
        self.assertIsNone(self.dump("link_hits"))
        self.assertEqual(self.hits_storage(), {})

    def test_cog_load_schedules_flush_loop(self):
        async def scenario():
            await self.cog.cog_load()
            self.assertIsNotNone(self.cog._hits_flush_task)
            await self.cog.cog_unload()
            self.assertIsNone(self.cog._hits_flush_task)

        self.run_async(scenario())

    def test_unload_flushes_pending_hits(self):
        self.run_async(self.cog._record_links(self.guild, {"a.example"}))
        self.assertEqual(self.hits_storage(), {})  # buffered, not persisted yet
        self.run_async(self.cog.cog_unload())
        self.assertEqual(self.pending_hits(), {})
        self.assertIn("a.example", self.hits_storage())

    def test_cog_unload_closes_session(self):
        close = mock.AsyncMock()
        self.cog._http = mock.MagicMock(close=close)
        self.run_async(self.cog.cog_unload())
        close.assert_awaited_once()


class ConstructorTests(CogTestCase):
    def test_loaded_lists(self):
        self.assertEqual(self.cog._allow_count, 3)
        self.assertEqual(self.cog._deny_count, 7)
        self.assertEqual(len(self.cog._shortener_domains), 3)
        self.assertTrue(self.cog.seen_links["evil.example"])
        self.assertFalse(self.cog.seen_links["example.com"])

    def test_blocked_wins_on_conflict(self):
        # "sub.example.com" is denylisted even though "example.com" is trusted.
        self.assertTrue(self.cog.seen_links["sub.example.com"])


if __name__ == "__main__":
    unittest.main()
