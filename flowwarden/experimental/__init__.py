"""Experimental / unstable extensions for flowwarden.

These modules are not part of the stable public API and may change
without notice. See ``flowwarden.stable`` for the supported tier.

Submodules
----------
- :mod:`~flowwarden.experimental.core` — bridge to the optional Rust
  ``flowwarden_core`` extension.
- :mod:`~flowwarden.experimental.skeleton_policy` — pure-Python reference
  implementation of the shared skeleton grammar (differential-tested
  against the Rust crate).
- :mod:`~flowwarden.experimental.canonical` — label coverage metrics.
- :mod:`~flowwarden.experimental.souffle_backend` — Soufflé Datalog
  evaluation back-end (optional, requires Soufflé installed).
"""
from __future__ import annotations

from flowwarden.experimental import (  # noqa: F401
    core,
    skeleton_policy,
)

__all__ = [
    "core",
    "skeleton_policy",
]
