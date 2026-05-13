"""flowwarden.stable — the semver-covered stable import surface.

Production code that wants an explicit, semver-pinned entry point should import
from this module rather than directly from ``flowwarden``::

    from flowwarden.stable import Label, LabelSet, Lattice, tool, guard

Every name exported here is part of the SemVer-major guarantee documented in
``flowwarden.__all__`` and ``flowwarden.STABLE_API``.  Adding a name is a
minor-version event; removing or renaming one is a major-version event.

``STABLE_API`` is a ``tuple`` of every exported name in declaration order,
mirroring ``flowwarden.__all__``.  It can be used for introspection::

    from flowwarden.stable import STABLE_API
    assert "Label" in STABLE_API

No symbols beyond ``STABLE_API`` itself are declared locally here; everything
else is re-exported from the parent package so there is exactly one definition
of each symbol.
"""
from __future__ import annotations

import flowwarden as _flowwarden

# Re-export every stable symbol into this namespace so that
#   ``from flowwarden.stable import Label``
# works identically to
#   ``from flowwarden import Label``
# but signals an explicit opt-in to the semver-pinned tier.
for _name in _flowwarden.__all__:
    globals()[_name] = getattr(_flowwarden, _name)

#: Ordered tuple of every stable, SemVer-covered export.
#: Mirrors ``flowwarden.__all__`` exactly.
STABLE_API: tuple[str, ...] = tuple(_flowwarden.__all__)

#: The set form, for membership tests.
STABLE_API_SET: frozenset[str] = frozenset(_flowwarden.__all__)

__all__: list[str] = list(_flowwarden.__all__) + ["STABLE_API", "STABLE_API_SET"]

del _name, _flowwarden
