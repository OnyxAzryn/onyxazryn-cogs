"""Periodic refresh of the upstream denylists and IP blocklists.

The lists are no longer manual snapshots committed to the repo: they are
downloaded into the cog data directory on a schedule and hot-swapped into
``seen_links``, so new entries take effect without a repo update or a cog
reload.  Cached copies are reused across restarts; the bundled files under
``data/`` only remain as a first-run/offline seed fallback for as long as
they exist.

The allowlist (``trusted_domains.json``) is deliberately not refreshed from
the network: an auto-fetched allowlist would let a compromised or mistaken
upstream vouch for malicious hosts and skip VirusTotal entirely, so it stays
bundled and manually curated.

Refreshing never blocks the scan pipeline: downloads and parsing of the
multi-megabyte files run in the shared session and in worker threads, and
readers keep seeing the previous list until the fully built replacement is
rebound in one atomic assignment.
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import aiohttp
from redbot.core import data_manager

from .constants import (
    BLOCKLIST_FETCH_TIMEOUT,
    BLOCKLIST_MAX_BYTES,
    BLOCKLIST_MAX_INVALID_IP_RATIO,
    BLOCKLIST_MIN_REMAINING_RATIO,
    BLOCKLIST_REFRESH_INTERVAL,
    BLOCKLIST_RETRY_INTERVAL,
    BLOCKLIST_SOURCES,
    BROWSER_UA,
    JSONDict,
)
from .logging_setup import log
from .utils import read_hosts_file_domains, read_ip_file_ips


class BlocklistsMixin:
    """Loading, fetching and atomic swapping of the upstream blocklists."""

    # ------------------------------------------------------------------
    #  Disk layout and metadata
    # ------------------------------------------------------------------
    def _blocklist_cache_dir(self) -> Path:
        """Directory holding the fetched copies (survives ``cog update``)."""
        return data_manager.cog_data_path(self) / "blocklists"

    async def _get_blocklist_meta(self) -> Dict[str, JSONDict]:
        """Read the per-source refresh metadata, tolerating a corrupt store."""
        raw = await self.config.blocklists_meta()
        if isinstance(raw, str) and raw:
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                log.warning("Blocklist metadata is corrupt – starting fresh.")
                return {}
        if not isinstance(raw, dict):
            return {}
        return {k: v for k, v in raw.items() if isinstance(v, dict)}

    async def _save_blocklist_meta(self, meta: Dict[str, JSONDict]) -> None:
        await self.config.blocklists_meta.set(json.dumps(meta))

    def _allowlist_bundled_updated(self) -> Optional[float]:
        """Unix mtime of the bundled allowlist file, or ``None`` if unreadable.

        The allowlist is never refreshed from the network, so the bundled
        file's modification time (updated on ``cog update``) is the only
        local signal of how current it is.
        """
        try:
            path = data_manager.bundled_data_path(self) / "trusted_domains.json"
            return path.stat().st_mtime
        except OSError:
            return None

    async def _blocklist_refresh_seconds(self) -> int:
        """The configured refresh interval, clamped to a sane floor."""
        interval = await self.config.blocklist_refresh_interval()
        if isinstance(interval, int) and interval >= 60:
            return interval
        return BLOCKLIST_REFRESH_INTERVAL

    # ------------------------------------------------------------------
    #  Loading and in-memory swap (sync cores, callable in a thread)
    # ------------------------------------------------------------------
    def _read_trust_lists_sync(self) -> Tuple[List[str], List[str], Dict[str, int]]:
        """
        Read the trusted list and every blocklist source from disk.

        Cached copies in the cog data directory win; a bundled file under
        ``data/`` acts as fallback while no fetched copy exists yet.  Returns
        the trusted entries, the merged blocked entries and a per-source
        entry count used for the refresh sanity gate.
        """
        bundled_path = data_manager.bundled_data_path(self)

        try:
            with open(bundled_path / "trusted_domains.json", encoding="utf-8") as f:
                trusted = json.load(f).get("trusted_domains", [])
        except Exception:
            log.exception("Failed to load trusted_domains.json")
            trusted = []

        cache_dir = self._blocklist_cache_dir()
        blocked: List[str] = []
        counts: Dict[str, int] = {}
        for name, source in BLOCKLIST_SOURCES.items():
            path = cache_dir / name
            if not path.exists():
                path = bundled_path / name
            if not path.exists():
                log.warning(
                    "Blocklist %s unavailable: no cached copy and no bundled seed.", name
                )
                counts[name] = 0
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    if source["format"] == "ip":
                        entries, _ = read_ip_file_ips(f)
                    else:
                        entries = read_hosts_file_domains(f)
            except Exception:
                log.exception("Failed to load blocklist %s", name)
                counts[name] = 0
                continue
            counts[name] = len(entries)
            blocked.extend(entries)

        return trusted, blocked, counts

    def _rebuild_seen_links(
        self, trusted: List[str], blocked: List[str], counts: Dict[str, int]
    ) -> None:
        """
        Rebuild the in-memory trust map and bind it in a single assignment.

        Readers only ever call ``self.seen_links.get(...)``, so rebinding the
        attribute is atomic on CPython – a refresh can swap the whole map
        while scans are in flight without any locking.
        """
        seen: Dict[str, bool] = dict.fromkeys((entry.lower() for entry in trusted), False)
        seen.update(dict.fromkeys((entry.lower() for entry in blocked), True))
        self.seen_links = seen
        # Effective loaded entry counts; a domain on both lists counts once,
        # as blocked, because ``seen_links`` is updated with the denylist last.
        self._allow_count = sum(1 for verdict in seen.values() if not verdict)
        self._deny_count = len(seen) - self._allow_count
        self._blocklist_counts = counts

    async def _reload_blocklists(self) -> None:
        """Re-read every list from disk off the event loop and swap it in."""
        trusted, blocked, counts = await asyncio.to_thread(self._read_trust_lists_sync)
        self._rebuild_seen_links(trusted, blocked, counts)
        log.info(
            "Reloaded trust lists: %d trusted and %d blocked domains active.",
            self._allow_count,
            self._deny_count,
        )

    # ------------------------------------------------------------------
    #  Fetching
    # ------------------------------------------------------------------
    def _parse_blocklist_payload(self, name: str, fmt: str, body: bytes) -> List[str]:
        """
        Parse one freshly downloaded source (runs in a worker thread).

        Raises ``ValueError`` for undecodable bodies or for "ip"-format files
        whose share of invalid lines suggests an upstream format change.
        """
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"body is not valid UTF-8: {exc}") from exc

        if fmt == "ip":
            entries, invalid = read_ip_file_ips(io.StringIO(text))
            total = len(entries) + invalid
            if total and invalid / total > BLOCKLIST_MAX_INVALID_IP_RATIO:
                raise ValueError(
                    f"{invalid}/{total} lines are not valid IP literals "
                    "(upstream format may have changed)"
                )
        else:
            entries = read_hosts_file_domains(io.StringIO(text))
        return entries

    async def _fetch_blocklist(self, name: str, meta: Dict[str, JSONDict]) -> str:
        """
        Fetch one source, returning ``"updated"`` or ``"unchanged"``.

        Raises on any failure (HTTP status, oversize body, failed sanity
        checks) so the caller keeps the previous file and list.  Conditional
        requests (ETag / Last-Modified) avoid re-downloading tens of megabytes
        from sources that have not changed, and the raw response body is
        stored byte-for-byte so the recorded validators stay valid.
        """
        source = BLOCKLIST_SOURCES[name]
        entry = dict(meta.get(name) or {})
        cache_dir = self._blocklist_cache_dir()
        path = cache_dir / name

        headers = {"User-Agent": BROWSER_UA}
        # Only validate against a file that still exists – a manually deleted
        # cache must trigger a full fetch, not a 304 for nothing.
        if path.exists():
            if entry.get("etag"):
                headers["If-None-Match"] = entry["etag"]
            elif entry.get("last_modified"):
                headers["If-Modified-Since"] = entry["last_modified"]

        timeout = aiohttp.ClientTimeout(total=BLOCKLIST_FETCH_TIMEOUT)
        async with self._http.get(source["url"], timeout=timeout, headers=headers) as resp:
            if resp.status == 304:
                log.debug("Blocklist %s unchanged (HTTP 304).", name)
                entry["fetched_at"] = time.time()
                entry["error"] = None
                meta[name] = entry
                return "unchanged"
            if resp.status != 200:
                raise ValueError(f"unexpected HTTP status {resp.status}")
            declared = resp.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > BLOCKLIST_MAX_BYTES:
                raise ValueError(f"declared size {declared} exceeds cap {BLOCKLIST_MAX_BYTES}")
            body = await resp.read()

        if len(body) > BLOCKLIST_MAX_BYTES:
            raise ValueError(f"response size {len(body)} exceeds cap {BLOCKLIST_MAX_BYTES}")

        entries = await asyncio.to_thread(self._parse_blocklist_payload, name, source["format"], body)
        if not entries:
            raise ValueError("no entries parsed from response")
        # Collapse protection: a sudden plunge in entry count means a
        # truncated or hijacked upstream must never disarm the denylist.
        prior = entry.get("entries") or getattr(self, "_blocklist_counts", {}).get(name, 0)
        if prior and len(entries) < prior * BLOCKLIST_MIN_REMAINING_RATIO:
            raise ValueError(
                f"entry count collapsed from {prior} to {len(entries)} – keeping previous list"
            )

        cache_dir.mkdir(parents=True, exist_ok=True)
        tmp = cache_dir / (name + ".tmp")
        tmp.write_bytes(body)
        os.replace(tmp, path)

        entry["etag"] = resp.headers.get("ETag")
        entry["last_modified"] = resp.headers.get("Last-Modified")
        entry["fetched_at"] = time.time()
        entry["entries"] = len(entries)
        entry["error"] = None
        meta[name] = entry
        log.info("Refreshed blocklist %s: %d entries.", name, len(entries))
        return "updated"

    async def _refresh_blocklists(
        self, names: Optional[List[str]] = None
    ) -> Dict[str, str]:
        """
        Refresh the given sources (all by default) and swap in new lists.

        Per-source failures are isolated: a failed source keeps its cached
        file and its metadata (including any ETag), only recording the error.
        Returns a ``{name: "updated" | "unchanged" | "failed"}`` mapping.
        """
        results: Dict[str, str] = {}
        async with self._blocklist_lock:
            meta = await self._get_blocklist_meta()
            for name in names if names is not None else list(BLOCKLIST_SOURCES):
                try:
                    results[name] = await self._fetch_blocklist(name, meta)
                except Exception as exc:
                    log.exception("Blocklist %s refresh failed – keeping previous copy.", name)
                    meta[name] = {**meta.get(name, {}), "error": f"{type(exc).__name__}: {exc}"}
                    results[name] = "failed"
            await self._save_blocklist_meta(meta)
            if any(status == "updated" for status in results.values()):
                await self._reload_blocklists()
        return results

    def _blocklist_is_stale(
        self, name: str, meta: Dict[str, JSONDict], now: float, interval: int
    ) -> bool:
        fetched_at = meta.get(name, {}).get("fetched_at")
        if not isinstance(fetched_at, (int, float)):
            return True
        return now - fetched_at >= interval

    async def _blocklist_refresh_loop(self) -> None:
        """Background loop: refresh due sources, retrying sooner on failure."""
        while True:
            try:
                interval = await self._blocklist_refresh_seconds()
                meta = await self._get_blocklist_meta()
                now = time.time()
                due = [
                    name
                    for name in BLOCKLIST_SOURCES
                    if self._blocklist_is_stale(name, meta, now, interval)
                ]
                if due:
                    results = await self._refresh_blocklists(due)
                    failed = any(status == "failed" for status in results.values())
                    await asyncio.sleep(BLOCKLIST_RETRY_INTERVAL if failed else interval)
                else:
                    await asyncio.sleep(interval)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Blocklist refresh loop iteration failed.")
                await asyncio.sleep(BLOCKLIST_RETRY_INTERVAL)
