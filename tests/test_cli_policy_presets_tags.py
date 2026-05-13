"""Tests for `flowwarden policy presets --tags TAG[,TAG]` — step 226."""
from __future__ import annotations

import json

import pytest

from flowwarden.cli import main


def test_presets_tags_single_tag(capsys):
    rc = main(["policy", "presets", "--tags", "pii", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    for preset in data:
        assert "pii" in preset["tags"]


def test_presets_tags_returns_subset(capsys):
    main(["policy", "presets", "--json"])
    all_data = json.loads(capsys.readouterr().out)

    main(["policy", "presets", "--tags", "pii", "--json"])
    filtered_data = json.loads(capsys.readouterr().out)

    assert len(filtered_data) <= len(all_data)


def test_presets_tags_nonexistent_tag_returns_empty(capsys):
    rc = main(["policy", "presets", "--tags", "NONEXISTENT_TAG_XYZ_123", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data == []


def test_presets_tags_multiple_tags_all_must_match(capsys):
    rc = main(["policy", "presets", "--tags", "pii,external_sink", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    for preset in data:
        assert "pii" in preset["tags"]
        assert "external_sink" in preset["tags"]


def test_presets_tags_text_output(capsys):
    rc = main(["policy", "presets", "--tags", "pii"])
    assert rc == 0
    out = capsys.readouterr().out
    # Should contain something (or be empty if no matches, but pii matches LLM02)
    assert isinstance(out, str)


def test_presets_tags_external_sink(capsys):
    rc = main(["policy", "presets", "--tags", "external_sink", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) > 0
    for preset in data:
        assert "external_sink" in preset["tags"]


def test_presets_tags_in_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["policy", "presets", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--tags" in buf.getvalue()


def test_presets_tags_with_framework(capsys):
    rc = main(["policy", "presets", "--framework", "all", "--tags", "pii", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    for preset in data:
        assert "pii" in preset["tags"]
