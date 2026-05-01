"""CLI smoke tests."""
from __future__ import annotations

import json
from pathlib import Path

from flowwarden.cli import main


def test_static_command(tmp_path: Path, capsys):
    (tmp_path / "a.py").write_text(
        "from flowwarden import tool\n@tool()\ndef foo(): pass\n"
    )
    rc = main(["static", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert any(t["name"] == "foo" for t in data["tools"])


def test_policy_lint(tmp_path: Path, capsys):
    p = tmp_path / "p.fw"
    p.write_text("forbid label(pii) flow_to tool(send_email).\n")
    rc = main(["policy", "lint", str(p)])
    assert rc == 0
    assert "OK: 1 rule" in capsys.readouterr().out


def test_policy_lint_error(tmp_path: Path, capsys):
    p = tmp_path / "p.fw"
    p.write_text("forbid badness\n")
    rc = main(["policy", "lint", str(p)])
    assert rc == 1
