"""Shared fixtures and fakes for the LinkGuardian unit tests."""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest import mock
from unittest.mock import AsyncMock, MagicMock

import tests  # noqa: F401  (installs the dependency stubs first)
from redbot.core import data_manager

import linkguardian.linkguardian as lg

# ---------------------------------------------------------------------------
# Data fixtures (loaded by the cog constructor)
#
# The allowlist is the only file bundled with the cog; the blocklists are
# fetched at runtime into the cog data directory, so their fixtures live in a
# ``blocklists/`` directory and ips.txt uses the upstream bare-IP format.
# ---------------------------------------------------------------------------

TRUSTED_DOMAINS = ["example.com", "github.com", "5.6.7.8"]
BLOCKED_DOMAINS = [
    "evil.example",
    "sub.example.com",  # blocked subdomain of a trusted domain
    "ads.evil.example",
    "tif.example",
    "ultimate.example",
    "hld.li",
]
BLOCKED_IPS = ["1.2.3.4"]


def write_data_files(directory: Path) -> None:
    """Write the bundled (repo-tracked) data: only the curated allowlist."""
    (directory / "trusted_domains.json").write_text(
        json.dumps({"trusted_domains": TRUSTED_DOMAINS}), encoding="utf-8"
    )


def write_cached_blocklists(directory: Path) -> None:
    """Write fetched-copy fixtures as the runtime cache layout in ``directory``."""
    cache = directory / "blocklists"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "hosts.txt").write_text(
        "# a comment line\n"
        "0.0.0.0 evil.example\n"
        "0.0.0.0 sub.example.com # inline comment\n"
        "127.0.0.1 ads.evil.example\n"
        "0.0.0.0 hld.li\n"
        "\n"
        "malformed-no-host\n",
        encoding="utf-8",
    )
    (cache / "tif.txt").write_text("0.0.0.0 tif.example\n", encoding="utf-8")
    (cache / "ultimate.txt").write_text("0.0.0.0 ultimate.example\n", encoding="utf-8")
    (cache / "ips.txt").write_text("# upstream bare-IP format\n1.2.3.4\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Mock builders
# ---------------------------------------------------------------------------


def make_role(role_id: int, name: str = "role") -> MagicMock:
    role = MagicMock(name=f"role-{name}")
    role.id = role_id
    role.name = name
    return role


def make_bot(api_key: Optional[str] = "test-key") -> MagicMock:
    bot = MagicMock(name="bot")
    tokens = {"api_key": api_key} if api_key else {}
    bot.get_shared_api_tokens = AsyncMock(return_value=tokens)
    return bot


def make_guild(guild_id: int = 100) -> MagicMock:
    guild = MagicMock(name="guild")
    guild.id = guild_id
    guild.name = "Test Guild"
    guild.me = MagicMock(name="bot-user")
    guild.me.id = 999
    guild.default_role = make_role(0, "@everyone")
    guild.get_channel = MagicMock(return_value=None)
    guild.get_role = MagicMock(return_value=None)
    guild.ban = AsyncMock()
    return guild


def make_member(guild: MagicMock, member_id: int = 200) -> MagicMock:
    member = MagicMock(name="member")
    member.id = member_id
    member.name = "tester"
    member.bot = False
    member.guild = guild
    member.roles = [make_role(5, "Member")]
    member.send = AsyncMock()
    member.add_roles = AsyncMock()
    member.remove_roles = AsyncMock()
    return member


def make_message(
    guild: MagicMock,
    member: MagicMock,
    content: str = "",
    message_id: int = 300,
    snapshots: Optional[List[Any]] = None,
) -> MagicMock:
    message = MagicMock(name="message")
    message.id = message_id
    message.content = content
    message.author = member
    message.guild = guild
    message.channel = SimpleNamespace(name="general")
    message.message_snapshots = snapshots if snapshots is not None else []
    message.delete = AsyncMock()
    return message


def make_snapshot(content: str) -> SimpleNamespace:
    return SimpleNamespace(content=content)


def make_ctx(guild: MagicMock, bot: MagicMock) -> MagicMock:
    ctx = MagicMock(name="ctx")
    ctx.guild = guild
    ctx.author = MagicMock(name="author")
    ctx.author.id = 42
    ctx.bot = bot
    ctx.send = AsyncMock()
    return ctx


def make_cfg(**overrides: Any) -> Dict[str, Any]:
    """A fully populated guild config dict like ``config.guild(g).all()``."""
    cfg = {
        "enabled": True,
        "excluded_roles": [],
        "report_channel": None,
        "punishment_action": "Warn",
        "punishment_role": None,
        "punishment_channel": None,
        "threshold": 1,
        "debug": False,
        "dmuser": True,
        "modlog_channel": None,
        "tls_checks": True,
        "track_links": True,
        "scan_forwards": True,
        "scan_stats": "",
    }
    cfg.update(overrides)
    return cfg


# ---------------------------------------------------------------------------
# Fake HTTP plumbing
# ---------------------------------------------------------------------------


class FakeResponse:
    """Async context-manager response matching what aiohttp exposes."""

    def __init__(
        self,
        status: int = 200,
        location: Optional[str] = None,
        json_data: Any = None,
        reason: str = "OK",
        json_error: Optional[Exception] = None,
        body: bytes = b"",
        headers: Optional[Dict[str, str]] = None,
    ):
        self.status = status
        self.reason = reason
        self.headers: Dict[str, str] = dict(headers or {})
        if location is not None:
            self.headers["Location"] = location
        self._json_data = json_data
        self._json_error = json_error
        self._body = body

    async def json(self) -> Any:
        if self._json_error is not None:
            raise self._json_error
        return self._json_data

    async def read(self) -> bytes:
        return self._body

    async def __aenter__(self) -> "FakeResponse":
        return self

    async def __aexit__(self, *exc_info) -> bool:
        return False


class FakeSession:
    """Stand-in for the ``aiohttp.ClientSession`` used by expansion/VT code.

    ``responses`` items are either ``FakeResponse`` instances (returned per
    ``get``/``post`` call, in call order) or exception instances (raised by
    the call itself).
    """

    def __init__(self, responses: Optional[List[Any]] = None, strict: bool = False):
        self.responses: List[Any] = list(responses or [])
        self.calls: List[tuple] = []
        self.strict = strict

    def get(self, url: str, **kwargs: Any):
        return self._request("GET", url, kwargs)

    def post(self, url: str, **kwargs: Any):
        return self._request("POST", url, kwargs)

    def _request(self, method: str, url: str, kwargs: Any):
        self.calls.append((url, kwargs))
        if self.responses:
            item = self.responses.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item
        if self.strict:
            raise AssertionError(f"unexpected HTTP {method} to {url}")
        return FakeResponse()

    async def close(self) -> None:
        pass


def vt_attributes(
    malicious: List[str] = (),
    suspicious: List[str] = (),
    clean: int = 0,
    url: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a VirusTotal ``attributes`` object from engine name lists."""
    results: Dict[str, Dict[str, str]] = {}
    for name in malicious:
        results[name] = {"category": "malicious", "result": "malicious"}
    for name in suspicious:
        results[name] = {"category": "suspicious", "result": "suspicious"}
    for i in range(clean):
        results[f"CleanAv{i}"] = {"category": "clean", "result": "clean"}
    attributes: Dict[str, Any] = {"last_analysis_results": results}
    if url:
        attributes["url"] = url
    return attributes


def vt_payload(attributes: Dict[str, Any]) -> Dict[str, Any]:
    return {"data": {"attributes": attributes}}


class FakeTime:
    """Controllable clock for ``time.time``/``time.monotonic``."""

    def __init__(self, start: float = 1_700_000_000.0):
        self.now = float(start)

    def time(self) -> float:
        return self.now

    def monotonic(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# ---------------------------------------------------------------------------
# Base test case
# ---------------------------------------------------------------------------


class CogTestCase(unittest.TestCase):
    """Provides a fully stubbed ``LinkGuardian`` cog plus Discord object mocks."""

    def setUp(self) -> None:
        self.data_dir = Path(tempfile.mkdtemp(prefix="lg-data-"))
        self.addCleanup(shutil.rmtree, self.data_dir, True)
        write_data_files(self.data_dir)

        # Stand-in for Red's per-instance data directory; seeded with the
        # fetched-blocklist fixtures so the cog starts with denylists loaded.
        self.cog_data_dir = Path(tempfile.mkdtemp(prefix="lg-cogdata-"))
        self.addCleanup(shutil.rmtree, self.cog_data_dir, True)
        write_cached_blocklists(self.cog_data_dir)

        for name, resolver in (
            ("bundled_data_path", lambda cog: self.data_dir),
            ("cog_data_path", lambda cog: self.cog_data_dir),
        ):
            patcher = mock.patch.object(data_manager, name, resolver)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.bot = make_bot()
        self.cog = lg.LinkGuardian(self.bot)
        self.cog._http = FakeSession()
        # The DNS private-address guard is stubbed as public by default to
        # keep tests hermetic (no resolver traffic); its real behaviour is
        # covered in test_ssrf_guard.py, and individual tests can override
        # this attribute (e.g. side_effect) to drive the guard's branches.
        self.cog._resolves_to_private = AsyncMock(return_value=False)

        self.guild = make_guild()
        self.member = make_member(self.guild)
        self.message = make_message(self.guild, self.member)
        self.ctx = make_ctx(self.guild, self.bot)

    # -- config helpers ----------------------------------------------------
    def preload(self, **values: Any) -> None:
        self.cog.config.preload(self.guild.id, **values)

    def dump(self, key: str) -> Any:
        return self.cog.config.dump(self.guild.id, key)

    def preload_global(self, **values: Any) -> None:
        self.cog.config.preload_global(**values)

    def dump_global(self, key: str) -> Any:
        return self.cog.config.dump_global(key)

    def parse_dump_global(self, key: str) -> Any:
        return json.loads(self.dump_global(key))

    # -- link-hit storage helpers ------------------------------------------
    def preload_hits(self, hits: Dict[str, Any]) -> None:
        """Seed the stored per-guild host map in the ``link_hits`` custom group."""
        self.run_async(self.cog.config.custom("link_hits", self.guild.id).set(hits))

    def hits_storage(self) -> Dict[str, Any]:
        """Stored link hits for the test guild (the flush buffer excluded)."""
        return self.cog.config.custom("link_hits", self.guild.id).peek() or {}

    def flush_hits(self) -> None:
        """Force the cog to persist its buffered hit deltas right now."""
        self.run_async(self.cog._flush_link_hits(self.guild.id))

    def pending_hits(self) -> Dict[str, Any]:
        """The cog's still-unflushed hit buffer for the test guild."""
        return self.cog._hits_pending.get(self.guild.id, {})

    # -- misc helpers -------------------------------------------------------
    @staticmethod
    def run_async(coro):
        return asyncio.run(coro)

    def patch_time(self) -> FakeTime:
        clock = FakeTime()
        time_patcher = mock.patch.object(time, "time", clock.time)
        monotonic_patcher = mock.patch.object(time, "monotonic", clock.monotonic)
        time_patcher.start()
        monotonic_patcher.start()
        self.addCleanup(time_patcher.stop)
        self.addCleanup(monotonic_patcher.stop)
        return clock

    def parse_dump(self, key: str) -> Any:
        return json.loads(self.dump(key))

    def sent_embed(self, send_mock: AsyncMock):
        return send_mock.await_args.kwargs["embed"]

    def field(self, embed, name: str) -> Any:
        found = embed.field_by_name(name)
        self.assertIsNotNone(found, f"embed field {name!r} missing")
        return found["value"]
