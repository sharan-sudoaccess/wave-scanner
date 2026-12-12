"""Logging setup.

Named ``log`` rather than ``logging`` so it never shadows the stdlib module.
Policy: request *bodies*, cookies and auth headers are never logged at any
level, because scan logs get pasted into tickets and write-ups.
"""

from __future__ import annotations

import logging
import sys
from typing import TextIO

LOGGER_NAME = "wave"


def get_logger(name: str | None = None) -> logging.Logger:
    """Return the ``wave`` logger or a child of it."""
    return logging.getLogger(f"{LOGGER_NAME}.{name}" if name else LOGGER_NAME)


def setup_logging(verbosity: int = 0, stream: TextIO | None = None) -> None:
    """Configure the ``wave`` logger: 0 = warnings, 1 = info, 2+ = debug."""
    level = logging.WARNING if verbosity <= 0 else logging.INFO if verbosity == 1 else logging.DEBUG
    logger = get_logger()
    logger.handlers.clear()
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
