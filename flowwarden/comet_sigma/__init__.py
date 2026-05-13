"""flowwarden ↔ Comet-Σ integration package.

Provides feature-flag-gated wiring of flowwarden's primary surfaces into
the Comet-Σ five-layer auditable controller stack
(L1 substrate, L2 governance, L3 uncertainty, L4 topology,
L5 oversight, L6 audit UI).

Per-sublayer feature flags live in :mod:`comet_sigma.flags`; nothing in
this subpackage takes effect unless the corresponding flag is enabled.

The Comet-Σ implementation is imported from the ``comet_sigma``
top-level package (see ``kitchensink/comet_sigma/``). If it is not on
``sys.path`` we attempt a best-effort bootstrap so flowwarden remains
importable without it.
"""
from __future__ import annotations

from ._loader import comet_sigma_available, ensure_comet_sigma  # noqa: F401

__all__ = ["comet_sigma_available", "ensure_comet_sigma"]
