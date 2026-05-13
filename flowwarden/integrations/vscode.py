"""VS Code integration helpers for flowwarden.

This module generates VS Code `settings.json` snippets that wire
``flowwarden policy lint`` as a custom task and file-watcher so
developers get in-editor feedback on policy files without leaving VS Code.

Usage
-----
From the command line (recommended)::

    python -m flowwarden.integrations.vscode          # print to stdout
    python -m flowwarden.integrations.vscode --merge  # merge into .vscode/settings.json

From Python::

    from flowwarden.integrations.vscode import generate_settings
    import json, pathlib

    snippet = generate_settings()
    pathlib.Path(".vscode/settings.json").write_text(json.dumps(snippet, indent=2))
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

__all__ = ["generate_settings", "merge_settings"]

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def generate_settings(
    *,
    policy_glob: str = "**/*.policy",
    python_path: str = "python",
) -> dict[str, Any]:
    """Return a VS Code ``settings.json`` fragment for flowwarden policy linting.

    The returned dict can be merged into an existing ``settings.json`` or
    written directly to ``.vscode/settings.json``.

    Parameters
    ----------
    policy_glob:
        Glob pattern relative to the workspace root that identifies policy
        files.  Defaults to ``"**/*.policy"``.
    python_path:
        Python interpreter used to invoke ``flowwarden``.  Defaults to
        ``"python"`` (picks up the active virtual environment on most
        platforms).  Set to ``"${command:python.interpreterPath}"`` to use
        the VS Code Python extension's active interpreter.

    Returns
    -------
    dict
        A ``settings.json``-compatible fragment containing:

        * ``"flowwarden.policyGlob"`` — the policy file glob.
        * ``"tasks.version"`` / ``"tasks.tasks"`` — a *Lint policy* task that
          runs ``flowwarden policy lint <file>`` via the VS Code *Tasks: Run
          Task* command or ``Ctrl+Shift+B`` (the default build group).
        * ``"files.watcherExclude"`` keys are left untouched; the snippet
          does **not** add exclusions.
    """
    lint_task: dict[str, Any] = {
        "label": "flowwarden: Lint policy",
        "type": "shell",
        "command": python_path,
        "args": [
            "-m",
            "flowwarden",
            "policy",
            "lint",
            "${file}",
        ],
        "presentation": {
            "reveal": "always",
            "panel": "dedicated",
            "clear": True,
        },
        "group": {
            "kind": "build",
            "isDefault": False,
        },
        "problemMatcher": {
            "owner": "flowwarden",
            "fileLocation": ["relative", "${workspaceFolder}"],
            "pattern": {
                "regexp": r"^(.*):(\d+):(\d+):\s+(error|warning):\s+(.*)$",
                "file": 1,
                "line": 2,
                "column": 3,
                "severity": 4,
                "message": 5,
            },
        },
    }

    static_task: dict[str, Any] = {
        "label": "flowwarden: Static analysis",
        "type": "shell",
        "command": python_path,
        "args": [
            "-m",
            "flowwarden",
            "static",
            "${workspaceFolder}",
        ],
        "presentation": {
            "reveal": "always",
            "panel": "dedicated",
            "clear": True,
        },
        "group": "build",
        "problemMatcher": [],
    }

    return {
        "flowwarden.policyGlob": policy_glob,
        "tasks": {
            "version": "2.0.0",
            "tasks": [lint_task, static_task],
        },
    }


def merge_settings(
    settings_path: str | Path = ".vscode/settings.json",
    *,
    policy_glob: str = "**/*.policy",
    python_path: str = "python",
) -> dict[str, Any]:
    """Merge flowwarden settings into an existing ``settings.json``.

    If *settings_path* does not exist it is created (along with the parent
    ``.vscode/`` directory).  Existing keys are preserved; only the
    ``"flowwarden.*"`` key and the task entries are updated.

    Parameters
    ----------
    settings_path:
        Path to the ``settings.json`` file. Defaults to
        ``.vscode/settings.json`` relative to the current directory.
    policy_glob, python_path:
        Forwarded to :func:`generate_settings`.

    Returns
    -------
    dict
        The merged settings dict (also written to disk).
    """
    path = Path(settings_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    existing: dict[str, Any] = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            existing = {}

    snippet = generate_settings(policy_glob=policy_glob, python_path=python_path)

    # Merge top-level keys.
    merged = {**existing}
    merged["flowwarden.policyGlob"] = snippet["flowwarden.policyGlob"]

    # Merge tasks: keep existing tasks that are not flowwarden-owned.
    fw_labels = {t["label"] for t in snippet["tasks"]["tasks"]}
    existing_tasks_cfg: dict[str, Any] = existing.get("tasks", {})
    existing_tasks: list[dict[str, Any]] = existing_tasks_cfg.get("tasks", [])
    kept_tasks = [t for t in existing_tasks if t.get("label") not in fw_labels]
    merged["tasks"] = {
        **existing_tasks_cfg,
        "version": "2.0.0",
        "tasks": kept_tasks + snippet["tasks"]["tasks"],
    }

    path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged


# ---------------------------------------------------------------------------
# CLI entry-point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="Generate VS Code settings for flowwarden policy linting."
    )
    parser.add_argument(
        "--merge",
        metavar="PATH",
        nargs="?",
        const=".vscode/settings.json",
        help="Merge into PATH (default: .vscode/settings.json) instead of printing.",
    )
    parser.add_argument(
        "--policy-glob",
        default="**/*.policy",
        help="Glob pattern for policy files (default: **/*.policy).",
    )
    parser.add_argument(
        "--python",
        default="python",
        dest="python_path",
        help="Python interpreter path (default: python).",
    )
    args = parser.parse_args()

    if args.merge:
        result = merge_settings(
            args.merge,
            policy_glob=args.policy_glob,
            python_path=args.python_path,
        )
        print(f"Merged into {args.merge}", file=sys.stderr)
    else:
        result = generate_settings(
            policy_glob=args.policy_glob,
            python_path=args.python_path,
        )
    print(json.dumps(result, indent=2))
