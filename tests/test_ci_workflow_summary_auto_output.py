"""Tests for GITHUB_STEP_SUMMARY auto-detection in workflow_summary — step 249."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from flowwarden.ci.workflow_summary import write_step_summary, generate_summary


_SARIF = {
    "version": "2.1.0",
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "runs": [
        {
            "tool": {"driver": {"name": "flowwarden", "rules": []}},
            "results": [],
        }
    ],
}


def test_write_step_summary_auto_detects_env(tmp_path, monkeypatch):
    out = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(out))
    rc = write_step_summary(_SARIF)
    assert rc == 0
    assert out.exists()


def test_write_step_summary_env_auto_writes_content(tmp_path, monkeypatch):
    out = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(out))
    write_step_summary(_SARIF)
    content = out.read_text()
    assert len(content) > 0


def test_write_step_summary_explicit_output_wins_over_env(tmp_path, monkeypatch):
    env_out = tmp_path / "env_summary.md"
    explicit_out = tmp_path / "explicit_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(env_out))
    write_step_summary(_SARIF, output_path=str(explicit_out))
    assert explicit_out.exists()


def test_write_step_summary_no_env_goes_to_stdout(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    rc = write_step_summary(_SARIF)
    assert rc == 0
    out = capsys.readouterr().out
    assert len(out) > 0


def test_generate_summary_returns_string():
    result = generate_summary(_SARIF)
    assert isinstance(result, str)


def test_write_step_summary_appends_to_existing(tmp_path, monkeypatch):
    out = tmp_path / "step_summary.md"
    out.write_text("# prior content\n")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(out))
    write_step_summary(_SARIF)
    content = out.read_text()
    assert "# prior content" in content
