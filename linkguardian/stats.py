"""Aggregate scan counters and per-guild link-hit tracking.

Message scans only touch in-memory buffers; a background loop flushes the
per-guild hit maps to Config once per interval, and the read helpers merge
the buffers back in so the views stay current.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime
from typing import Any, Dict, List, Optional, Tuple

import discord

from .constants import JSONDict, LINK_HITS_FLUSH_INTERVAL, MAX_TRACKED_LINKS
from .logging_setup import log


class StatsMixin:
    """Storage, aggregation and presentation of LinkGuardian statistics."""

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
