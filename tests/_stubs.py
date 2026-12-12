"""In-memory stand-ins for the cog's third-party dependencies.

Importing this module (normally done through ``tests/__init__.py``) registers
lightweight stub packages in ``sys.modules`` **before** anything imports
``linkguardian``, which depends on ``discord``, ``aiohttp`` and
``redbot.core``.  The stubs only implement what the cog actually touches, so
the test suite runs on a bare Python install with no extra packages.
"""

from __future__ import annotations

import asyncio
import copy
import sys
import types
from pathlib import Path
from typing import Any, Dict, Optional

# ---------------------------------------------------------------------------
# discord stub
# ---------------------------------------------------------------------------

discord_stub = types.ModuleType("discord")


class HTTPException(Exception):
    pass


class Forbidden(HTTPException):
    pass


class NotFound(HTTPException):
    pass


class Color:
    def __init__(self, value: int = 0):
        self.value = value

    @classmethod
    def red(cls) -> "Color":
        return cls(0xE74C3C)

    @classmethod
    def blue(cls) -> "Color":
        return cls(0x3498DB)

    @classmethod
    def orange(cls) -> "Color":
        return cls(0xE67E22)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Color) and other.value == self.value

    def __repr__(self) -> str:
        return f"Color({self.value:#x})"


class Embed:
    def __init__(self, **kwargs: Any):
        self.title: Optional[str] = kwargs.get("title")
        self.description: Optional[str] = kwargs.get("description")
        self.color: Optional[Color] = kwargs.get("color")
        self.timestamp = kwargs.get("timestamp")
        self.fields: list = []
        self.footer: dict = {}

    def add_field(self, *, name: str = None, value: str = None, inline: bool = True) -> None:
        self.fields.append({"name": name, "value": value, "inline": inline})

    def set_footer(self, *, text: str = None, **kwargs: Any) -> None:
        self.footer["text"] = text

    def field_by_name(self, name: str) -> Optional[dict]:
        for field in self.fields:
            if field["name"] == name:
                return field
        return None


discord_stub.HTTPException = HTTPException
discord_stub.Forbidden = Forbidden
discord_stub.NotFound = NotFound
discord_stub.Color = Color
discord_stub.Embed = Embed
for _model_name in ("Guild", "Member", "Role", "TextChannel", "Message", "User", "Object"):
    setattr(discord_stub, _model_name, type(_model_name, (), {}))

# ---------------------------------------------------------------------------
# aiohttp stub
# ---------------------------------------------------------------------------

aiohttp_stub = types.ModuleType("aiohttp")


class ClientError(Exception):
    pass


class ClientTimeout:
    def __init__(self, total: float = None, **kwargs: Any):
        self.total = total
        self.kwargs = kwargs

    def __repr__(self) -> str:
        return f"ClientTimeout(total={self.total})"


class ClientSession:
    """Placeholder session – tests always replace ``cog._http``."""

    def __init__(self, **kwargs: Any):
        self.closed = False
        self.init_kwargs = kwargs

    async def close(self) -> None:
        self.closed = True


aiohttp_stub.ClientError = ClientError
aiohttp_stub.ClientTimeout = ClientTimeout
aiohttp_stub.ClientSession = ClientSession

# ---------------------------------------------------------------------------
# redbot.core stub (Config, commands, checks, data_manager, modlog)
# ---------------------------------------------------------------------------


class FakeConfig:
    """Minimal async stand-in for ``redbot.core.Config``.

    Values are stored per guild id in plain dicts.  Attribute access on a
    guild setting returns a callable value object supporting the subset of
    the real API the cog uses: ``await value()``, ``value.set()``,
    ``value.clear()`` and ``value.get_lock()``.
    """

    def __init__(self) -> None:
        self._defaults: Dict[str, Any] = {}
        self._guilds: Dict[int, "_GuildState"] = {}
        self.custom_groups: Dict[str, int] = {}
        # group name -> {identifier path tuple -> stored value}
        self._custom: Dict[str, Dict[tuple, Any]] = {}
        self._custom_locks: Dict[tuple, asyncio.Lock] = {}
        # Global-scope registration/store, mirroring the Config root group.
        self._global_defaults: Dict[str, Any] = {}
        self._global_store: Dict[str, Any] = {}

    @classmethod
    def get_conf(cls, cog=None, identifier=None, force_registration=False, **kwargs):
        return cls()

    def __getattr__(self, key: str):
        # The real BaseConfig exposes registered global keys directly on the
        # object (``await config.some_key()``); mirror that here.  Only called
        # on normal lookup misses, so regular methods are unaffected.
        defaults = self.__dict__.get("_global_defaults", {})
        if key.startswith("_") or key not in defaults:
            raise AttributeError(key)
        return _GlobalValue(self, key)

    def register_guild(self, **defaults: Any) -> None:
        self._defaults.update(copy.deepcopy(defaults))

    def register_global(self, **defaults: Any) -> None:
        self._global_defaults.update(copy.deepcopy(defaults))

    def init_custom(self, group_name: str, identifier_count: int) -> None:
        existing = self.custom_groups.setdefault(group_name, identifier_count)
        if existing != identifier_count:
            raise ValueError(
                f"Cannot change identifier count of already registered group: {group_name}"
            )

    def custom(self, group_name: str, *identifiers: Any) -> "FakeCustomValue":
        if group_name not in self.custom_groups:
            raise ValueError(f"Group identifier not initialized: {group_name}")
        if len(identifiers) != self.custom_groups[group_name]:
            raise ValueError(f"Wrong identifier count for custom group: {group_name}")
        path = tuple(map(str, identifiers))
        store = self._custom.setdefault(group_name, {})
        return FakeCustomValue(store, path, self._custom_locks, (group_name, *path))

    def _state_for(self, guild_id: int) -> "_GuildState":
        return self._guilds.setdefault(int(guild_id), _GuildState())

    def guild(self, guild) -> "FakeGuildSettings":
        return self.guild_from_id(guild.id)

    def guild_from_id(self, guild_id: int) -> "FakeGuildSettings":
        return FakeGuildSettings(self._state_for(guild_id), self._defaults)

    async def all_guilds(self) -> Dict[int, Dict[str, Any]]:
        out: Dict[int, Dict[str, Any]] = {}
        for guild_id, state in self._guilds.items():
            merged = {key: copy.deepcopy(value) for key, value in self._defaults.items()}
            # Raw stored keys surface as well, even when unregistered, just
            # like the real Config merges stored data over defaults.
            for key, value in state.store.items():
                merged[key] = copy.deepcopy(value)
            out[guild_id] = merged
        return out

    # -- test helpers -----------------------------------------------------
    def preload(self, guild_id: int, **values: Any) -> None:
        """Write raw values into a guild's store without going through async."""
        self._state_for(guild_id).store.update(values)

    def dump(self, guild_id: int, key: str) -> Any:
        """Return the raw stored value for ``key`` (or ``None`` if unset)."""
        return self._state_for(guild_id).store.get(key)

    def preload_global(self, **values: Any) -> None:
        """Write raw values into the global store without going through async."""
        self._global_store.update(values)

    def dump_global(self, key: str) -> Any:
        """Return the raw stored global value for ``key`` (or ``None``)."""
        return self._global_store.get(key)


class _GuildState:
    def __init__(self) -> None:
        self.store: Dict[str, Any] = {}
        self.locks: Dict[str, asyncio.Lock] = {}


class FakeGuildSettings:
    def __init__(self, state: _GuildState, defaults: Dict[str, Any]):
        self._state = state
        self._defaults = defaults

    def __getattr__(self, key: str):
        if key.startswith("_") or key not in self._defaults:
            raise AttributeError(key)
        return _FakeValue(self, key)

    def current(self, key: str) -> Any:
        # Defaults are computed on read, never lazily persisted, so a guild
        # store only ever holds explicitly written values (like real Config).
        if key in self._state.store:
            return self._state.store[key]
        return copy.deepcopy(self._defaults[key])

    def set_raw(self, key: str, value: Any) -> None:
        self._state.store[key] = value

    def clear_key(self, key: str) -> None:
        self._state.store.pop(key, None)

    def clear_all(self) -> None:
        self._state.store.clear()

    async def clear_raw(self, *nested_path: Any) -> None:
        self._state.store.pop(str(nested_path[0]), None)

    def lock_for(self, key: str) -> asyncio.Lock:
        return self._state.locks.setdefault(key, asyncio.Lock())

    async def all(self) -> Dict[str, Any]:
        return {key: copy.deepcopy(self.current(key)) for key in self._defaults}

    async def clear(self) -> None:
        self.clear_all()


class _FakeValue:
    def __init__(self, settings: FakeGuildSettings, key: str):
        self._settings = settings
        self._key = key

    async def __call__(self) -> Any:
        return self._settings.current(self._key)

    async def set(self, value: Any) -> None:
        self._settings.set_raw(self._key, value)

    async def clear(self) -> None:
        self._settings.clear_key(self._key)

    def get_lock(self) -> asyncio.Lock:
        return self._settings.lock_for(self._key)


class _GlobalValue:
    """Async value object for a key registered via ``register_global``."""

    def __init__(self, config: "FakeConfig", key: str):
        self._config = config
        self._key = key

    async def __call__(self) -> Any:
        store = self._config._global_store
        if self._key in store:
            return copy.deepcopy(store[self._key])
        return copy.deepcopy(self._config._global_defaults[self._key])

    async def set(self, value: Any) -> None:
        self._config._global_store[self._key] = value

    async def clear(self) -> None:
        self._config._global_store.pop(self._key, None)


class FakeCustomValue:
    """Stand-in for the ``Group`` returned by ``Config.custom(...)``.

    Values live in the owning ``FakeConfig._custom`` store keyed by the
    identifier path, so the storage layer matches how the real custom group
    documents are isolated from the guild settings document.
    """

    def __init__(
        self,
        store: Dict[tuple, Any],
        path: tuple,
        locks: Dict[tuple, asyncio.Lock],
        lock_key: tuple,
    ):
        self._store = store
        self._path = path
        self._locks = locks
        self._lock_key = lock_key

    async def __call__(self) -> Any:
        return copy.deepcopy(self._store.get(self._path))

    async def all(self) -> Any:
        return await self()

    async def set(self, value: Any) -> None:
        if not isinstance(value, dict):
            raise ValueError("You may only set the value of a group to be a dict.")
        self._store[self._path] = copy.deepcopy(value)

    async def clear(self) -> None:
        self._store.pop(self._path, None)

    def get_lock(self) -> asyncio.Lock:
        # Locks are kept per FakeConfig instance: tests run each case in a
        # fresh event loop, and a lock bound to a closed loop is unusable.
        return self._locks.setdefault(self._lock_key, asyncio.Lock())

    def peek(self) -> Any:
        """Synchronous raw storage view for tests (deep copy or ``None``)."""
        return copy.deepcopy(self._store.get(self._path))


commands_stub = types.ModuleType("redbot.core.commands")


class Cog:
    @classmethod
    def listener(cls, name: str = None):
        def decorator(func):
            return func

        return decorator


class Bot:
    pass


class Context:
    pass


def command(*args, **kwargs):
    def decorator(func):
        return func

    return decorator


def group(*args, **kwargs):
    def decorator(func):
        func.command = command
        func.group = group
        return func

    return decorator


def guild_only():
    def decorator(func):
        return func

    return decorator


def has_permissions(**perms):
    def decorator(func):
        return func

    return decorator


commands_stub.Cog = Cog
commands_stub.Bot = Bot
commands_stub.Context = Context
commands_stub.command = command
commands_stub.group = group
commands_stub.guild_only = guild_only
commands_stub.has_permissions = has_permissions

checks_stub = types.ModuleType("redbot.core.checks")


def _passthrough_decorator_factory():
    def factory(*args, **kwargs):
        def decorator(func):
            return func

        return decorator

    return factory


checks_stub.admin = _passthrough_decorator_factory()
checks_stub.admin_or_permissions = _passthrough_decorator_factory()
checks_stub.is_owner = _passthrough_decorator_factory()
checks_stub.mod = _passthrough_decorator_factory()
checks_stub.mod_or_permissions = _passthrough_decorator_factory()
checks_stub.check_cog_role_hierarchy = _passthrough_decorator_factory()

data_manager_stub = types.ModuleType("redbot.core.data_manager")


def bundled_data_path(cog) -> Path:
    # Tests patch this to point at a temporary directory of fixture data.
    return Path.cwd()


def cog_data_path(cog) -> Path:
    # Tests patch this to point at a temporary directory standing in for
    # Red's per-instance JSON data directory.
    return Path.cwd()


data_manager_stub.bundled_data_path = bundled_data_path
data_manager_stub.cog_data_path = cog_data_path

modlog_stub = types.ModuleType("redbot.core.modlog")


async def create_case(*args: Any, **kwargs: Any):
    return None


modlog_stub.create_case = create_case

core_stub = types.ModuleType("redbot.core")
core_stub.Config = FakeConfig
core_stub.commands = commands_stub
core_stub.checks = checks_stub
core_stub.data_manager = data_manager_stub
core_stub.modlog = modlog_stub

redbot_stub = types.ModuleType("redbot")
redbot_stub.core = core_stub

bot_stub = types.ModuleType("redbot.core.bot")


class Red(Bot):
    pass


bot_stub.Red = Red

# ---------------------------------------------------------------------------
# registration – order matters: parents before children
# ---------------------------------------------------------------------------

# Forced even when a real package is importable, so the suite stays
# deterministic and dependency-free either way.
sys.modules["discord"] = discord_stub
sys.modules["aiohttp"] = aiohttp_stub
sys.modules["redbot"] = redbot_stub
sys.modules["redbot.core"] = core_stub
sys.modules["redbot.core.bot"] = bot_stub
sys.modules["redbot.core.commands"] = commands_stub
sys.modules["redbot.core.checks"] = checks_stub
sys.modules["redbot.core.data_manager"] = data_manager_stub
sys.modules["redbot.core.modlog"] = modlog_stub
