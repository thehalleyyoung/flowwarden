"""Tests for `flowwarden init --template {minimal,standard,strict}` — step 227."""
from __future__ import annotations

import pytest

from flowwarden.cli import main


def test_init_minimal_template(tmp_path, capsys):
    rc = main(["init", str(tmp_path), "--template", "minimal"])
    assert rc == 0
    policy = (tmp_path / "policy.fw").read_text()
    assert "allow" in policy
    assert "forbid" not in policy


def test_init_standard_template(tmp_path, capsys):
    rc = main(["init", str(tmp_path), "--template", "standard"])
    assert rc == 0
    assert (tmp_path / "policy.fw").exists()


def test_init_strict_template(tmp_path, capsys):
    rc = main(["init", str(tmp_path), "--template", "strict"])
    assert rc == 0
    policy = (tmp_path / "policy.fw").read_text()
    assert "redact" in policy
    assert "require_attestation" in policy
    assert "forbid" in policy


def test_init_strict_template_has_pii(tmp_path, capsys):
    main(["init", str(tmp_path), "--template", "strict"])
    policy = (tmp_path / "policy.fw").read_text()
    assert "pii" in policy


def test_init_default_template_is_standard(tmp_path, capsys):
    # No --template → standard
    main(["init", str(tmp_path)])
    assert (tmp_path / "policy.fw").exists()


def test_init_fails_if_policy_exists(tmp_path, capsys):
    (tmp_path / "policy.fw").write_text("# existing")
    rc = main(["init", str(tmp_path)])
    assert rc != 0


def test_init_force_overwrites(tmp_path, capsys):
    (tmp_path / "policy.fw").write_text("# old")
    rc = main(["init", str(tmp_path), "--force", "--template", "minimal"])
    assert rc == 0
    policy = (tmp_path / "policy.fw").read_text()
    assert "allow" in policy


def test_init_dry_run_no_write(tmp_path, capsys):
    rc = main(["init", str(tmp_path), "--dry-run", "--template", "strict"])
    assert rc == 0
    assert not (tmp_path / "policy.fw").exists()


def test_init_template_in_help():
    import io, sys
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        main(["init", "--help"])
    except SystemExit:
        pass
    finally:
        sys.stdout = old
    assert "--template" in buf.getvalue()
    assert "strict" in buf.getvalue()
