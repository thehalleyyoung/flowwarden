"""Tests for `flowwarden policy presets --output PATH` — step 247."""
from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from flowwarden.cli import main


def test_presets_output_creates_file(tmp_path, capsys):
    out = tmp_path / "preset.fw"
    rc = main(["policy", "presets", "--output", str(out)])
    assert rc == 0
    assert out.exists()


def test_presets_output_file_has_content(tmp_path, capsys):
    out = tmp_path / "preset.fw"
    main(["policy", "presets", "--output", str(out)])
    content = out.read_text()
    assert len(content) > 10  # non-trivial content


def test_presets_output_prints_ok(tmp_path, capsys):
    out = tmp_path / "preset.fw"
    main(["policy", "presets", "--output", str(out)])
    stdout = capsys.readouterr().out
    assert "OK:" in stdout or str(out) in stdout


def test_presets_output_with_framework(tmp_path, capsys):
    out = tmp_path / "hipaa.fw"
    rc = main(["policy", "presets", "--framework", "HIPAA", "--output", str(out)])
    assert rc == 0
    assert out.exists()


def test_presets_output_no_flag_goes_to_stdout(capsys):
    rc = main(["policy", "presets"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "preset" in out.lower() or "LLM" in out


def test_presets_output_in_help():
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["policy", "presets", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--output" in buf.getvalue()
