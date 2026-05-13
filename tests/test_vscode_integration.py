"""Tests for flowwarden.integrations.vscode (Step 127)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from flowwarden.integrations.vscode import generate_settings, merge_settings


# ---------------------------------------------------------------------------
# generate_settings
# ---------------------------------------------------------------------------


def test_generate_settings_returns_dict() -> None:
    result = generate_settings()
    assert isinstance(result, dict)


def test_generate_settings_has_policy_glob_key() -> None:
    result = generate_settings()
    assert "flowwarden.policyGlob" in result
    assert result["flowwarden.policyGlob"] == "**/*.policy"


def test_generate_settings_custom_policy_glob() -> None:
    result = generate_settings(policy_glob="policies/**/*.pol")
    assert result["flowwarden.policyGlob"] == "policies/**/*.pol"


def test_generate_settings_has_tasks() -> None:
    result = generate_settings()
    assert "tasks" in result
    tasks_cfg = result["tasks"]
    assert tasks_cfg["version"] == "2.0.0"
    assert "tasks" in tasks_cfg
    assert isinstance(tasks_cfg["tasks"], list)
    assert len(tasks_cfg["tasks"]) >= 2


def test_generate_settings_lint_task_present() -> None:
    result = generate_settings()
    labels = [t["label"] for t in result["tasks"]["tasks"]]
    assert "flowwarden: Lint policy" in labels


def test_generate_settings_static_task_present() -> None:
    result = generate_settings()
    labels = [t["label"] for t in result["tasks"]["tasks"]]
    assert "flowwarden: Static analysis" in labels


def test_generate_settings_lint_task_calls_policy_lint() -> None:
    result = generate_settings()
    tasks = {t["label"]: t for t in result["tasks"]["tasks"]}
    lint = tasks["flowwarden: Lint policy"]
    args = lint["args"]
    assert "policy" in args
    assert "lint" in args


def test_generate_settings_static_task_calls_static() -> None:
    result = generate_settings()
    tasks = {t["label"]: t for t in result["tasks"]["tasks"]}
    static = tasks["flowwarden: Static analysis"]
    args = static["args"]
    assert "static" in args


def test_generate_settings_lint_task_has_problem_matcher() -> None:
    result = generate_settings()
    tasks = {t["label"]: t for t in result["tasks"]["tasks"]}
    lint = tasks["flowwarden: Lint policy"]
    assert "problemMatcher" in lint
    pm = lint["problemMatcher"]
    assert isinstance(pm, dict)
    assert "pattern" in pm


def test_generate_settings_custom_python_path() -> None:
    result = generate_settings(python_path="/usr/local/bin/python3.12")
    tasks = {t["label"]: t for t in result["tasks"]["tasks"]}
    lint = tasks["flowwarden: Lint policy"]
    assert lint["command"] == "/usr/local/bin/python3.12"


def test_generate_settings_is_json_serialisable() -> None:
    result = generate_settings()
    dumped = json.dumps(result)
    assert json.loads(dumped) == result


# ---------------------------------------------------------------------------
# merge_settings
# ---------------------------------------------------------------------------


def test_merge_settings_creates_file_when_absent(tmp_path: Path) -> None:
    target = tmp_path / ".vscode" / "settings.json"
    merge_settings(target)
    assert target.exists()


def test_merge_settings_creates_parent_dir(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "dir" / "settings.json"
    merge_settings(target)
    assert target.parent.is_dir()


def test_merge_settings_result_is_json_serialisable(tmp_path: Path) -> None:
    target = tmp_path / "settings.json"
    result = merge_settings(target)
    assert json.loads(target.read_text()) == result


def test_merge_settings_preserves_existing_keys(tmp_path: Path) -> None:
    target = tmp_path / "settings.json"
    target.write_text(json.dumps({"editor.fontSize": 14, "editor.tabSize": 2}))
    result = merge_settings(target)
    assert result["editor.fontSize"] == 14
    assert result["editor.tabSize"] == 2


def test_merge_settings_updates_flowwarden_key(tmp_path: Path) -> None:
    target = tmp_path / "settings.json"
    target.write_text(json.dumps({"flowwarden.policyGlob": "old/**/*.pol"}))
    result = merge_settings(target, policy_glob="new/**/*.policy")
    assert result["flowwarden.policyGlob"] == "new/**/*.policy"


def test_merge_settings_does_not_duplicate_tasks(tmp_path: Path) -> None:
    target = tmp_path / "settings.json"
    merge_settings(target)
    merge_settings(target)  # second call
    result = json.loads(target.read_text())
    labels = [t["label"] for t in result["tasks"]["tasks"]]
    assert labels.count("flowwarden: Lint policy") == 1
    assert labels.count("flowwarden: Static analysis") == 1


def test_merge_settings_preserves_non_flowwarden_tasks(tmp_path: Path) -> None:
    existing = {
        "tasks": {
            "version": "2.0.0",
            "tasks": [
                {"label": "npm build", "type": "npm", "script": "build"},
            ],
        }
    }
    target = tmp_path / "settings.json"
    target.write_text(json.dumps(existing))
    result = merge_settings(target)
    labels = [t["label"] for t in result["tasks"]["tasks"]]
    assert "npm build" in labels
    assert "flowwarden: Lint policy" in labels


def test_merge_settings_handles_corrupt_json_gracefully(tmp_path: Path) -> None:
    target = tmp_path / "settings.json"
    target.write_text("{not valid json")
    # Should not raise; treat as empty.
    result = merge_settings(target)
    assert "flowwarden.policyGlob" in result
