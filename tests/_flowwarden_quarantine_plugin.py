"""Pytest plugin: deselect tests listed in ``tests/QUARANTINE.toml``.

Implements 100_STEPS.md §45 ("flaky-test quarantine policy"). The plugin is
registered alongside the no-network plugin from ``tests/conftest.py`` so it
is loaded before any test code runs.

Behaviour
---------

* Reads ``tests/QUARANTINE.toml`` once at session start.
* By default, deselects every test whose nodeid appears in the manifest.
  Quarantined tests do not influence pass/fail of the regular suite.
* The ``--run-quarantined`` CLI flag inverts the default: only quarantined
  tests are collected. This is the mode used by ``scripts/run_quarantined.py``
  for the nightly retry runner.
* The plugin also records, for each collected test, whether it carries the
  ``@pytest.mark.flaky`` marker. The companion guard test
  (``tests/test_flaky_quarantine_policy.py``) consumes that data via the
  ``flowwarden_flaky_index`` session attribute to enforce the invariants
  documented in ``docs/flaky-test-policy.md``.

The plugin has zero third-party dependencies. ``tomllib`` ships with the
stdlib on Python 3.11+; we fall back to ``tomli`` on 3.10.
"""

from __future__ import annotations

import datetime as _dt
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Set

if sys.version_info >= (3, 11):
    import tomllib as _toml
else:  # pragma: no cover - 3.10 fallback
    try:
        import tomli as _toml  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover
        _toml = None  # type: ignore[assignment]


_MANIFEST_PATH = Path(__file__).resolve().parent / "QUARANTINE.toml"
_MANIFEST_ENV = "FW_QUARANTINE_MANIFEST"
_REQUIRED_FIELDS = ("nodeid", "owner", "reason", "issue", "opened", "expires")
_MAX_QUARANTINE_DAYS = 90


def _resolve_manifest_path() -> Path:
    """Honor the ``FW_QUARANTINE_MANIFEST`` env var if set.

    This is the hook used by ``scripts/run_quarantined.py`` when invoked with
    ``--manifest``: the runner exports the override into the env so spawned
    pytest subprocesses see the same manifest.
    """
    override = os.environ.get(_MANIFEST_ENV)
    if override:
        return Path(override).expanduser().resolve()
    return _MANIFEST_PATH


def _load_manifest(path: Path | None = None) -> List[Dict[str, Any]]:
    if path is None:
        path = _resolve_manifest_path()
    if not path.exists():
        return []
    if _toml is None:  # pragma: no cover - only on 3.10 without tomli
        return []
    with path.open("rb") as fh:
        data = _toml.load(fh)
    entries = data.get("quarantined") or []
    if not isinstance(entries, list):
        raise ValueError(
            f"{path}: top-level `quarantined` must be a TOML array; got {type(entries).__name__}"
        )
    normalized: List[Dict[str, Any]] = []
    for idx, raw in enumerate(entries):
        if not isinstance(raw, dict):
            raise ValueError(
                f"{path}: quarantined[{idx}] must be a table; got {type(raw).__name__}"
            )
        normalized.append(raw)
    return normalized


def validate_entry(entry: Dict[str, Any], *, today: _dt.date | None = None) -> List[str]:
    """Return a list of human-readable validation errors for *entry*.

    Pure function so the guard test can call it without going through pytest
    plugin internals.
    """

    today = today or _dt.date.today()
    errors: List[str] = []
    for field in _REQUIRED_FIELDS:
        if field not in entry:
            errors.append(f"missing required field {field!r}")
    if errors:
        return errors

    nodeid = entry["nodeid"]
    if not isinstance(nodeid, str) or "::" not in nodeid:
        errors.append(f"nodeid must look like 'tests/foo.py::test_bar'; got {nodeid!r}")

    owner = entry["owner"]
    if not isinstance(owner, str) or not owner.startswith("@"):
        errors.append(f"owner must be a GitHub handle starting with '@'; got {owner!r}")

    reason = entry["reason"]
    if not isinstance(reason, str) or len(reason.strip()) < 16:
        errors.append("reason must be a non-trivial string (>=16 chars)")

    issue = entry["issue"]
    if not isinstance(issue, str) or not (
        issue.startswith("http://")
        or issue.startswith("https://")
        or issue.lower().startswith("gh-")
        or issue.startswith("#")
    ):
        errors.append(
            f"issue must be a URL, '#NNN', or 'gh-NNN' tracking reference; got {issue!r}"
        )

    opened = _coerce_date(entry["opened"])
    if opened is None:
        errors.append(f"opened must be an ISO date YYYY-MM-DD; got {entry['opened']!r}")
    elif opened > today:
        errors.append(f"opened={opened.isoformat()} is in the future")

    expires = _coerce_date(entry["expires"])
    if expires is None:
        errors.append(f"expires must be an ISO date YYYY-MM-DD; got {entry['expires']!r}")
    elif opened is not None and expires < opened:
        errors.append(
            f"expires={expires.isoformat()} is before opened={opened.isoformat()}"
        )
    elif opened is not None and (expires - opened).days > _MAX_QUARANTINE_DAYS:
        errors.append(
            f"expires-opened={ (expires - opened).days } days exceeds policy max "
            f"{_MAX_QUARANTINE_DAYS} (see docs/flaky-test-policy.md)"
        )
    elif expires < today:
        errors.append(
            f"expires={expires.isoformat()} has passed; fix the test or "
            "re-justify the entry"
        )

    if "max_fail_rate" in entry:
        rate = entry["max_fail_rate"]
        if not isinstance(rate, (int, float)) or not 0 <= float(rate) <= 1:
            errors.append(f"max_fail_rate must be a number in [0, 1]; got {rate!r}")

    return errors


def _coerce_date(value: Any) -> _dt.date | None:
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str):
        try:
            return _dt.date.fromisoformat(value)
        except ValueError:
            return None
    return None


def _quarantined_nodeids(entries: List[Dict[str, Any]]) -> Set[str]:
    return {e["nodeid"] for e in entries if isinstance(e.get("nodeid"), str)}


# ---------------------------------------------------------------------------
# pytest hooks
# ---------------------------------------------------------------------------


def pytest_addoption(parser):  # type: ignore[no-untyped-def]
    group = parser.getgroup("flowwarden")
    group.addoption(
        "--run-quarantined",
        action="store_true",
        default=False,
        dest="flowwarden_run_quarantined",
        help=(
            "Collect ONLY tests listed in tests/QUARANTINE.toml (used by the "
            "nightly retry runner). Without this flag, those tests are "
            "deselected from the default run."
        ),
    )


def pytest_configure(config):  # type: ignore[no-untyped-def]
    try:
        entries = _load_manifest()
    except Exception as exc:  # pragma: no cover - defensive
        # Don't take down the whole suite on a malformed manifest; the guard
        # test will fail loudly and surface the exact problem.
        config._flowwarden_quarantine_load_error = exc  # type: ignore[attr-defined]
        entries = []
    config._flowwarden_quarantine_entries = entries  # type: ignore[attr-defined]
    config._flowwarden_quarantine_nodeids = _quarantined_nodeids(entries)  # type: ignore[attr-defined]


def pytest_collection_modifyitems(config, items):  # type: ignore[no-untyped-def]
    quarantined: Set[str] = getattr(config, "_flowwarden_quarantine_nodeids", set())
    run_q = config.getoption("flowwarden_run_quarantined", default=False)

    flaky_index: Dict[str, Dict[str, Any]] = {}
    selected = []
    deselected = []
    for item in items:
        marker = item.get_closest_marker("flaky")
        if marker is not None:
            flaky_index[item.nodeid] = {
                "args": list(marker.args),
                "kwargs": dict(marker.kwargs),
            }
        is_q = item.nodeid in quarantined
        if run_q:
            if is_q:
                selected.append(item)
            else:
                deselected.append(item)
        else:
            if is_q:
                deselected.append(item)
            else:
                selected.append(item)

    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = selected

    # Expose for the guard test.
    config._flowwarden_flaky_index = flaky_index  # type: ignore[attr-defined]


def pytest_report_header(config):  # type: ignore[no-untyped-def]
    entries = getattr(config, "_flowwarden_quarantine_entries", [])
    err = getattr(config, "_flowwarden_quarantine_load_error", None)
    bits = [f"flowwarden-quarantine: {len(entries)} entr{'y' if len(entries)==1 else 'ies'}"]
    if config.getoption("flowwarden_run_quarantined", default=False):
        bits.append("(running ONLY quarantined tests)")
    if err is not None:  # pragma: no cover - defensive
        bits.append(f"[load error: {err!r}]")
    return " ".join(bits)
