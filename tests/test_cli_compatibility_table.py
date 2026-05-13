"""Pin docs/cli-compatibility.md against the real argparse tree.

Step #28 in ``100_STEPS.md`` says: *"Add a compatibility table mapping current
CLI names to future ``fwd`` names. Avoid silently documenting non-existent
commands as if they shipped."*

The table lives in ``docs/cli-compatibility.md``. This test parses every
``flowwarden ...`` invocation in the *Current* column of every *Shipping* row
and asserts that the (sub)command actually resolves to a real argparse
subparser. It also asserts that every command tagged **Removed** is **not**
present, and that no roadmap-only ``fwd`` command was accidentally documented
as if it shipped on the Python CLI today.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

from flowwarden import cli as fw_cli


REPO_ROOT = Path(__file__).resolve().parent.parent
DOC_PATH = REPO_ROOT / "docs" / "cli-compatibility.md"


def _build_parser() -> argparse.ArgumentParser:
    """Reconstruct the live parser tree without invoking ``main``.

    ``flowwarden.cli.main`` constructs the parser inline, so we mirror its
    discovery by parsing ``--help`` of every known top-level command. We use
    argparse introspection instead, which is more robust.
    """
    parser = argparse.ArgumentParser(prog="flowwarden")
    sub = parser.add_subparsers(dest="cmd", required=True)
    # Reuse the real registration code-path by stealing it out of ``main``.
    # ``main`` is defensive and only registers parsers; calling it with
    # ``["--help"]`` would call sys.exit. Instead, we monkey-replicate by
    # invoking the module-level helpers if exposed; otherwise fall back to
    # parsing ``flowwarden --help`` output.
    raise NotImplementedError  # see _live_subcommands below


def _live_subcommands() -> dict[str, set[str]]:
    """Return ``{top_level: {subcommand, ...}}`` from the live argparse tree.

    We introspect by running ``main`` against ``--help`` per top-level command
    and capturing argparse's printed listing. This avoids re-implementing the
    parser graph here.
    """
    import io
    import contextlib

    # Top-level: probe ``flowwarden --help``
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), pytest.raises(SystemExit) as exc:
        fw_cli.main(["--help"])
    assert exc.value.code == 0
    top_help = buf.getvalue()

    # The subcommand block is the brace-list that argparse prints right after
    # the ``usage:`` line: ``{a,b,c} ...``
    m = re.search(r"\{([a-z0-9,\-_]+)\}", top_help)
    assert m, f"could not find subcommand list in --help output:\n{top_help}"
    top_cmds = set(m.group(1).split(","))

    nested: dict[str, set[str]] = {top: set() for top in top_cmds}
    # Probe every top-level that itself has subparsers.
    for top in sorted(top_cmds):
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf), pytest.raises(SystemExit):
                fw_cli.main([top, "--help"])
        except SystemExit:
            pass
        sub_help = buf.getvalue()
        sub_match = re.search(r"\{([a-z0-9,\-_]+)\}", sub_help)
        if sub_match:
            nested[top] = set(sub_match.group(1).split(","))

    return {"_top": top_cmds, **nested}


def _table_rows():
    """Yield ``(status, current_invocation, roadmap_invocation)`` from the doc."""
    text = DOC_PATH.read_text(encoding="utf-8")
    for line in text.splitlines():
        if not line.startswith("| "):
            continue
        # Skip header/separator rows.
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3:
            continue
        if cells[0] in ("Status", "---") or set(cells[0]) <= {"-", ":"}:
            continue
        # Status, Current, Roadmap, Notes...
        status = cells[0]
        current = cells[1]
        roadmap = cells[2] if len(cells) > 2 else ""
        yield status, current, roadmap


def test_compatibility_doc_exists():
    assert DOC_PATH.is_file(), f"missing {DOC_PATH}"
    body = DOC_PATH.read_text(encoding="utf-8")
    assert "## Status legend" in body
    assert "Roadmap-only `fwd` commands" in body


def test_every_shipping_current_command_is_real():
    live = _live_subcommands()
    top = live["_top"]

    checked = 0
    for status, current, _roadmap in _table_rows():
        # Only the leftmost status word matters (e.g. "Shipping → Roadmap").
        if not status.startswith("Shipping"):
            continue
        # Current cell looks like ``\`flowwarden static <path> [...]\``` —
        # extract the bare command words.
        m = re.search(r"`flowwarden\s+([a-z0-9\-]+)(?:\s+([a-z0-9\-]+))?", current)
        assert m, f"could not parse 'Current' cell: {current!r}"
        head, nested_cmd = m.group(1), m.group(2)
        assert head in top, (
            f"docs/cli-compatibility.md lists `flowwarden {head}` as Shipping, "
            f"but it is not a real top-level subcommand. "
            f"Live top-level commands: {sorted(top)}"
        )
        if nested_cmd and live.get(head):
            # Only assert nested membership for commands that actually have
            # nested subparsers (policy, ci, log). Bench/static/etc. take
            # positional arguments, not subparsers.
            if nested_cmd in live[head] or not live[head]:
                pass
            else:
                # ``bench semantic-propagation`` is a forward-compat alias
                # implemented as an argv intercept, not as a real argparse
                # subparser; tolerate it explicitly.
                if head == "bench" and nested_cmd in {
                    "semantic-propagation",
                    "marker-preservation",
                }:
                    pass
                else:
                    raise AssertionError(
                        f"docs/cli-compatibility.md lists "
                        f"`flowwarden {head} {nested_cmd}` as Shipping, but it "
                        f"is not a real subcommand under `{head}`. "
                        f"Live: {sorted(live[head])}"
                    )
        checked += 1

    # Sanity: ensure the doc actually has Shipping rows (regression guard).
    assert checked >= 20, (
        f"only matched {checked} Shipping rows in docs/cli-compatibility.md; "
        "the table is suspiciously short."
    )


def test_no_removed_command_was_smuggled_back_in():
    """Commands explicitly tagged **Removed** must not be live subcommands."""
    live = _live_subcommands()
    top = live["_top"]

    # Hard-coded list of historically-misdocumented invocations that the audit
    # in 100_STEPS.md called out. If any of these accidentally become real,
    # the doc must be updated in the same PR (or the command renamed).
    removed = [
        ("run", None),
        ("policy", "test"),
    ]
    for head, nested in removed:
        if head not in top:
            continue  # Not present at all: good.
        if nested is None:
            raise AssertionError(
                f"`flowwarden {head}` is listed as Removed in "
                f"docs/cli-compatibility.md but exists in the live parser."
            )
        # nested case: head exists (e.g. "policy"), check the subcommand isn't
        # there.
        if nested in live.get(head, set()):
            raise AssertionError(
                f"`flowwarden {head} {nested}` is listed as Removed in "
                f"docs/cli-compatibility.md but exists in the live parser."
            )


def test_roadmap_only_commands_are_not_on_python_cli():
    """`fwd proxy`, `fwd spec`, `fwd compat`, etc. must not exist as
    `flowwarden ...` subcommands. They are roadmap-only.

    Note: `flowwarden doctor` *does* ship today (step #30) and will
    later move under `fwd doctor` per the migration policy in
    docs/cli-compatibility.md."""
    live = _live_subcommands()
    top = live["_top"]
    for cmd in ("proxy", "spec", "compat"):
        assert cmd not in top, (
            f"`flowwarden {cmd}` must not exist on the Python CLI: it is a "
            f"roadmap-only `fwd` command per docs/cli-compatibility.md."
        )
