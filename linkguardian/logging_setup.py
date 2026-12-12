"""Shared logger and per-action correlation-ID machinery.

Every module in the package imports ``log`` from here so a single named
logger carries the whole cog, and calls ``_begin_action()`` at its entry
points so all log lines produced while one action runs share an ID.
"""

from __future__ import annotations

import contextvars
import logging
import uuid

log = logging.getLogger("red.OnyxAzryn-Cogs.LinkGuardian")
log.setLevel(logging.DEBUG)  # Debug entries are emitted; admins can toggle via config.

# Short ID tying together every log line produced while one action (a message
# scan or a command invocation) is processed.  ``_begin_action`` sets it at
# the entry point and the filter below injects it into every record, so no
# helper needs to plumb the ID through its own calls.  ContextVars are copied
# per asyncio task, which matches Red dispatching each event/command in its
# own task, so concurrent actions never share an ID.
_CORRELATION_ID: contextvars.ContextVar[str] = contextvars.ContextVar(
    "linkguardian_correlation_id", default=""
)


class _CorrelationFilter(logging.Filter):
    """Prefix every record logged during an action with that action's ID."""

    def __init__(self) -> None:
        super().__init__("linkguardian_correlation")

    def filter(self, record: logging.LogRecord) -> bool:
        correlation_id = _CORRELATION_ID.get()
        if correlation_id:
            # Hex prefix only – it never introduces stray ``%`` conversions.
            record.msg = f"[{correlation_id}] {record.msg}"
        return True


# Named loggers survive cog reloads, so drop any filter from a previous
# module instance before adding ours to keep prefixes from stacking up.
log.filters[:] = [f for f in log.filters if getattr(f, "name", None) != "linkguardian_correlation"]
log.addFilter(_CorrelationFilter())


def _begin_action() -> str:
    """Mint a correlation ID for the action running in the current task."""
    correlation_id = uuid.uuid4().hex[:8]
    _CORRELATION_ID.set(correlation_id)
    return correlation_id
