"""Single source of truth for the flowwarden version string.

All other version references — ``pyproject.toml``, ``Cargo.toml`` manifests,
``CITATION.cff``, and spec schema constants — are derived from this file by
running ``python scripts/sync_version.py``.  A CI drift-guard job
(``scripts/sync_version.py --check``) fails if any consumer diverges.

Increment this number before every release and run ``sync_version.py`` to
propagate it everywhere.
"""

__version__: str = "0.0.1"
