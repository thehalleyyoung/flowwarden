"""Examples gallery — discoverable runnable scenarios.

Each ``examples/0N-<slug>.py`` script in this directory exposes:

* ``SCENARIO``  — a dict describing the scenario (id, title, policy,
  expected outcome).
* ``run()``     — a zero-arg function that executes the scenario
  end-to-end against the actual flowwarden runtime (no test doubles)
  and returns a result dict.

This module loads every numbered example file by path (the leading
digit makes them invalid Python module names for ``import``) and
exposes them as a list of :class:`GalleryEntry` objects. The
test-suite uses this discovery mechanism so adding a new ``0N-…``
file in this directory automatically picks up a new gallery test.
"""
from __future__ import annotations

import importlib.util
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


_FILENAME_RE = re.compile(r"^(\d{2})-(?P<slug>[a-z0-9\-]+)\.py$")


@dataclass
class GalleryEntry:
    number: int
    slug: str
    path: Path
    scenario: dict[str, Any]
    run: Callable[..., dict[str, Any]]


def _load_module(path: Path):
    mod_name = f"flowwarden_example_{path.stem.replace('-', '_')}"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load example at {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def discover(directory: Path | None = None) -> list[GalleryEntry]:
    """Return the list of gallery entries in numerical order."""
    directory = directory or Path(__file__).resolve().parent
    entries: list[GalleryEntry] = []
    for path in sorted(directory.iterdir()):
        match = _FILENAME_RE.match(path.name)
        if not match:
            continue
        module = _load_module(path)
        scenario = getattr(module, "SCENARIO", None)
        run = getattr(module, "run", None)
        if scenario is None or run is None:
            continue
        entries.append(GalleryEntry(
            number=int(match.group(1)),
            slug=match.group("slug"),
            path=path,
            scenario=scenario,
            run=run,
        ))
    return entries


def get(scenario_id: str) -> GalleryEntry:
    """Look up a single gallery entry by its ``SCENARIO['id']``."""
    for entry in discover():
        if entry.scenario.get("id") == scenario_id:
            return entry
    raise KeyError(scenario_id)


__all__ = ["GalleryEntry", "discover", "get"]
