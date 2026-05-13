"""Tests for the canonical ``flowwarden`` package logger.

Step 12 of ``docs/100_STEPS.md``: ensure the project owns a single
canonical logger and that importing the package is silent (no stray
print debugging, no handlers leaking onto the root logger).
"""
from __future__ import annotations

import io
import logging

import flowwarden
from flowwarden._logging import PACKAGE_LOGGER_NAME, get_logger


def test_package_exposes_get_logger() -> None:
    assert flowwarden.get_logger is get_logger
    assert "get_logger" in flowwarden.__all__


def test_root_logger_has_null_handler_only_once() -> None:
    root = logging.getLogger(PACKAGE_LOGGER_NAME)
    null_handlers = [h for h in root.handlers if isinstance(h, logging.NullHandler)]
    assert len(null_handlers) == 1, (
        f"expected exactly one NullHandler attached to the {PACKAGE_LOGGER_NAME!r} "
        f"logger, found {[type(h).__name__ for h in root.handlers]}"
    )


def test_get_logger_returns_descendants() -> None:
    assert get_logger().name == PACKAGE_LOGGER_NAME
    assert get_logger("flowwarden").name == PACKAGE_LOGGER_NAME
    assert get_logger("flowwarden.runtime").name == "flowwarden.runtime"
    assert get_logger("runtime").name == "flowwarden.runtime"
    assert get_logger("policy.parser").name == "flowwarden.policy.parser"


def test_logger_has_no_default_level() -> None:
    """Library code must not impose a level on its caller."""
    assert logging.getLogger(PACKAGE_LOGGER_NAME).level == logging.NOTSET


def test_logger_records_propagate_to_user_handler() -> None:
    """Application code can wire its own handler onto ``flowwarden``."""
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(name)s|%(levelname)s|%(message)s"))

    log = get_logger("test_logger_records")
    pkg_log = logging.getLogger(PACKAGE_LOGGER_NAME)
    prev_level = pkg_log.level
    pkg_log.addHandler(handler)
    pkg_log.setLevel(logging.DEBUG)
    try:
        log.debug("hello-flow-%d", 12)
    finally:
        pkg_log.removeHandler(handler)
        pkg_log.setLevel(prev_level)

    out = buf.getvalue()
    assert "flowwarden.test_logger_records|DEBUG|hello-flow-12" in out
