"""Pre-commit hook runner for ``flowwarden policy lint``.

Supports ``--from-ref`` / ``--to-ref`` git-diff mode to lint only changed
``.fw`` files, making it fast in large repos where only a subset of policy
files change per commit.

Usage in ``.pre-commit-hooks.yaml``::

    - id: flowwarden-policy-lint-diff
      entry: python -m flowwarden.integrations.pre_commit
      args: [--strict]

Or invoked directly::

    python -m flowwarden.integrations.pre_commit \\
        --from-ref HEAD~1 --to-ref HEAD \\
        --strict \\
        [path/to/policy.fw ...]

When no paths are given and ``--from-ref``/``--to-ref`` are both set, the
changed ``.fw`` files between those two refs are discovered via ``git diff
--name-only``.  When pre-commit provides explicit file paths as positional
arguments, those are used directly (the standard pre-commit protocol).
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Sequence


def _git_changed_fw_files(from_ref: str, to_ref: str) -> list[Path]:
    """Return `.fw` files changed between *from_ref* and *to_ref*."""
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=d", from_ref, to_ref],
            capture_output=True,
            text=True,
            check=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        return []
    return [
        Path(line.strip())
        for line in result.stdout.splitlines()
        if line.strip().endswith(".fw")
    ]


def _lint_file(path: Path, *, strict: bool) -> list[str]:
    """Lint a single ``.fw`` file.  Returns a list of human-readable messages.

    Returns an empty list on success.
    """
    from flowwarden.cli import main as fw_main

    args: list[str] = ["policy", "lint", str(path)]
    if strict:
        args.append("--strict")
    # Run in-process (no subprocess overhead).
    try:
        rc = fw_main(args)
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 2
    if rc != 0:
        return [f"policy lint failed (rc={rc}): {path}"]
    return []


def run(
    paths: list[Path],
    *,
    from_ref: str | None = None,
    to_ref: str | None = None,
    strict: bool = False,
) -> int:
    """Lint *paths*, or discover changed ``.fw`` files from git diff.

    When *paths* is non-empty it takes precedence (standard pre-commit mode).
    When *paths* is empty and both *from_ref* and *to_ref* are set, changed
    ``.fw`` files are discovered via ``git diff``.

    Returns 0 if all linted files pass, 1 otherwise.
    """
    targets: list[Path] = list(paths)
    if not targets and from_ref and to_ref:
        targets = _git_changed_fw_files(from_ref, to_ref)

    if not targets:
        return 0

    errors: list[str] = []
    for p in targets:
        if not p.exists():
            errors.append(f"file not found: {p}")
            continue
        errors.extend(_lint_file(p, strict=strict))

    for msg in errors:
        print(msg, file=sys.stderr)
    return 1 if errors else 0


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="flowwarden-pre-commit",
        description="Run flowwarden policy lint as a pre-commit hook.",
    )
    p.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Explicit .fw files to lint (provided by pre-commit).",
    )
    p.add_argument(
        "--from-ref",
        default=None,
        metavar="REF",
        help="Base git ref for diff-mode discovery.",
    )
    p.add_argument(
        "--to-ref",
        default=None,
        metavar="REF",
        help="Target git ref for diff-mode discovery.",
    )
    p.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Exit 1 for warnings as well as errors.",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    return run(
        list(args.paths),
        from_ref=args.from_ref,
        to_ref=args.to_ref,
        strict=args.strict,
    )


if __name__ == "__main__":
    raise SystemExit(main())
