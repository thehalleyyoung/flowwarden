"""Stub bridge to the optional Rust ``flowwarden_core`` extension.

The Rust crate under ``flowwarden-core/`` ships a deliberately
conservative *skeleton* policy parser/evaluator that the Python
reference implementation in :mod:`flowwarden.experimental.skeleton_policy`
is differentially tested against. When the compiled extension is
unavailable (most environments), :data:`AVAILABLE` is ``False`` and
the differential tests skip cleanly — see ``docs/100_STEPS.md`` step 1.

The names exposed here mirror the eventual extension's public surface
so that test modules can ``from flowwarden.experimental import core``
without guarding the import itself; only feature-gated test cases
need to consult :data:`AVAILABLE`.
"""
from __future__ import annotations

from typing import Any

#: True iff the compiled ``flowwarden_core`` extension is importable.
AVAILABLE: bool = False

try:  # pragma: no cover — exercised only when the wheel ships the .so
    import flowwarden_core as _ext  # type: ignore[import-not-found]
except Exception:  # noqa: BLE001 — any import failure means "unavailable"
    _ext = None
else:
    AVAILABLE = True


def __getattr__(name: str) -> Any:  # pragma: no cover — see above
    if _ext is None:
        raise AttributeError(
            f"flowwarden.experimental.core.{name} is unavailable: the "
            "compiled flowwarden_core extension is not installed."
        )
    return getattr(_ext, name)


__all__ = [
    "AVAILABLE",
    # Extension symbols listed here so that the contract test
    # `test_core_module_lists_parse_skeleton_policy` can assert
    # ``"parse_skeleton_policy" in core.__all__`` whether or not
    # the compiled extension is installed.
    "parse_skeleton_policy",
    "evaluate_graph",
    "Label",
    "LabelSet",
    "Effect",
    "Rule",
    "Policy",
    "Decision",
    "ProvenanceNode",
    "ProvenanceEdge",
    "ProvenanceGraph",
    "NodeDecision",
    "version",
    "crate_versions",
]
