"""Internal logging utilities for the :mod:`flowwarden` package.

flowwarden is a *library* first, so we follow the standard Python
recommendation for libraries:

* expose a single canonical logger named ``"flowwarden"``;
* attach a :class:`logging.NullHandler` at import time so importing the
  package never installs a handler on the root logger or emits a
  ``"No handlers could be found for logger ..."`` warning;
* never call :func:`logging.basicConfig`, never set a level, never add
  any other handler — configuration is the application's job.

Internal modules should use :func:`get_logger` (which returns a child
of the canonical ``"flowwarden"`` logger) for any diagnostic output
that previously would have been a stray ``print()``. User-facing CLI
output continues to use :func:`print` deliberately because that is
the contract of a CLI: stdout is the result, stderr is the error.

Examples
--------
>>> from flowwarden._logging import get_logger
>>> log = get_logger(__name__)
>>> log.name.startswith("flowwarden")
True
"""
from __future__ import annotations

import logging
from typing import Optional

PACKAGE_LOGGER_NAME = "flowwarden"

_root_logger = logging.getLogger(PACKAGE_LOGGER_NAME)

# Attach a single NullHandler exactly once. Re-imports (e.g. during
# pytest reloads) must not stack handlers.
if not any(isinstance(h, logging.NullHandler) for h in _root_logger.handlers):
    _root_logger.addHandler(logging.NullHandler())


def get_logger(name: Optional[str] = None) -> logging.Logger:
    """Return a child of the canonical ``flowwarden`` logger.

    Parameters
    ----------
    name:
        Optional dotted module name (typically ``__name__``). If the
        name already lives under the ``flowwarden`` namespace, it is
        used as-is; otherwise it becomes a child of
        ``"flowwarden"`` (e.g. ``"flowwarden.<name>"``). Passing
        ``None`` returns the root package logger itself.

    Returns
    -------
    logging.Logger
        A logger guaranteed to be the package logger or one of its
        descendants, so application-level configuration on
        ``"flowwarden"`` propagates as expected.
    """
    if name is None or name == PACKAGE_LOGGER_NAME:
        return _root_logger
    if name.startswith(PACKAGE_LOGGER_NAME + "."):
        return logging.getLogger(name)
    return logging.getLogger(f"{PACKAGE_LOGGER_NAME}.{name}")


__all__ = ["PACKAGE_LOGGER_NAME", "get_logger"]
