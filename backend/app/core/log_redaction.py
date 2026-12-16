"""Keep credentials out of server logs.

Browsers can't set headers on a WebSocket, so the alert stream carries the JWT
as ``?token=...``. Uvicorn logs full request paths (the access log, and the
``[accepted]`` line for WebSockets), which would write live tokens to disk.
This filter rewrites any ``token=`` query value to ``[redacted]`` before a
record is emitted.
"""

from __future__ import annotations

import logging
import re

_TOKEN_QUERY = re.compile(r"(?i)((?:access_)?token=)[^&\s\"']+")


def redact(text: str) -> str:
    return _TOKEN_QUERY.sub(r"\1[redacted]", text)


class RedactTokensFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact(record.msg)
        # Keep the args tuple's shape: uvicorn's access formatter unpacks it.
        if isinstance(record.args, tuple):
            record.args = tuple(redact(a) if isinstance(a, str) else a for a in record.args)
        return True


def install() -> None:
    """Attach the filter to the uvicorn loggers that print request paths."""
    for name in ("uvicorn.access", "uvicorn.error"):
        logger = logging.getLogger(name)
        if not any(isinstance(f, RedactTokensFilter) for f in logger.filters):
            logger.addFilter(RedactTokensFilter())
