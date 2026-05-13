"""Best-effort loader for the optional ``comet_sigma`` dependency.

The Comet-Σ controller stack ships out-of-tree at
``kitchensink/comet_sigma/`` (see the project README). When flowwarden
is installed in a working tree that already has ``comet_sigma`` on the
import path nothing extra needs to happen. When it is not, we look for
a sibling ``kitchensink/comet_sigma`` directory and add its parent to
``sys.path`` so the integration modules can ``import comet_sigma``.

Failure is silent: every comet_sigma feature is gated by an env-var
flag in :mod:`comet_sigma.flags`, all of which default to OFF, so
flowwarden remains fully usable even if the dependency is missing.
"""
from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path


_BOOTSTRAP_ENV = "FLOWWARDEN_COMET_SIGMA_PATH"
# Shorter alias accepted for ergonomics (e.g. ``COMET_SIGMA_PATH=/some/dir``).
_BOOTSTRAP_ENV_SHORT = "COMET_SIGMA_PATH"


def _candidate_parents() -> list[Path]:
    cands: list[Path] = []
    # Accept both the namespaced and the short alias.
    for env_key in (_BOOTSTRAP_ENV, _BOOTSTRAP_ENV_SHORT):
        env_path = os.environ.get(env_key)
        if env_path:
            cands.append(Path(env_path))
    here = Path(__file__).resolve()
    for ancestor in [here.parent, *here.parents]:
        cands.append(ancestor / "kitchensink")
        cands.append(ancestor.parent / "kitchensink")
    seen: set[Path] = set()
    out: list[Path] = []
    for c in cands:
        try:
            r = c.resolve()
        except OSError:
            continue
        if r in seen:
            continue
        seen.add(r)
        if (r / "comet_sigma" / "__init__.py").is_file():
            out.append(r)
    return out


def ensure_comet_sigma() -> bool:
    """Make ``comet_sigma`` importable if possible. Return True on success."""
    try:
        importlib.import_module("comet_sigma")
        return True
    except Exception:
        pass
    for parent in _candidate_parents():
        sp = str(parent)
        if sp not in sys.path:
            sys.path.insert(0, sp)
        try:
            importlib.import_module("comet_sigma")
            return True
        except Exception:
            continue
    return False


def comet_sigma_available() -> bool:
    try:
        importlib.import_module("comet_sigma")
        return True
    except Exception:
        return ensure_comet_sigma()


__all__ = ["ensure_comet_sigma", "comet_sigma_available",
           "_BOOTSTRAP_ENV", "_BOOTSTRAP_ENV_SHORT"]
