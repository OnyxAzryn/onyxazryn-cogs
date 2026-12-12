"""LinkGuardian unit test suite.

Importing this package installs in-memory stubs for the cog's external
dependencies (``discord``, ``aiohttp``, ``redbot.core``) so the tests can run
without Red, discord.py or aiohttp installed::

    python -m unittest discover -s tests -t .
"""

from . import _stubs  # noqa: F401  (import for side effect: installs dependency stubs)
