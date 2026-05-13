"""Tests for stable ``policy.fw@sha256:`` content addressing (100_STEPS §52)."""
from __future__ import annotations

from pathlib import Path

import pytest

from flowwarden import (
    POLICY_URI_RE,
    POLICY_URI_SHORT_LEN,
    Policy,
    normalise_policy_source,
    parse_policy,
    parse_policy_content_uri,
    policy_content_uri,
    policy_content_uri_from_path,
)


FIXTURE = Path(__file__).parent / "fixtures" / "policy.fw"
SOURCE = FIXTURE.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Wire-format shape
# ---------------------------------------------------------------------------


def test_uri_shape_full() -> None:
    uri = policy_content_uri(SOURCE)
    assert uri.startswith("policy.fw@sha256:")
    name, hex_ = parse_policy_content_uri(uri)
    assert name == "policy.fw"
    assert len(hex_) == 64
    assert all(c in "0123456789abcdef" for c in hex_)


def test_uri_shape_short() -> None:
    uri = policy_content_uri(SOURCE, short=True)
    name, hex_ = parse_policy_content_uri(uri)
    assert len(hex_) == POLICY_URI_SHORT_LEN == 12


def test_short_is_prefix_of_full() -> None:
    full = policy_content_uri(SOURCE)
    short = policy_content_uri(SOURCE, short=True)
    _, full_hex = parse_policy_content_uri(full)
    _, short_hex = parse_policy_content_uri(short)
    assert full_hex.startswith(short_hex)


def test_uri_from_path_uses_basename(tmp_path: Path) -> None:
    p = tmp_path / "my_rules.fw"
    p.write_text(SOURCE, encoding="utf-8")
    uri = policy_content_uri_from_path(p)
    name, _ = parse_policy_content_uri(uri)
    assert name == "my_rules.fw"


def test_parse_policy_content_uri_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        parse_policy_content_uri("not-a-uri")
    with pytest.raises(ValueError):
        parse_policy_content_uri("policy.fw@md5:deadbeef")
    with pytest.raises(ValueError):
        parse_policy_content_uri("policy.fw@sha256:zzz")


def test_invalid_name_rejected() -> None:
    with pytest.raises(ValueError):
        policy_content_uri(SOURCE, name="")
    with pytest.raises(ValueError):
        policy_content_uri(SOURCE, name="bad name.fw")
    with pytest.raises(ValueError):
        policy_content_uri(SOURCE, name="x@y")


# ---------------------------------------------------------------------------
# Stability — cosmetic edits MUST NOT change the URI
# ---------------------------------------------------------------------------


def test_stable_under_added_comments() -> None:
    base = policy_content_uri(SOURCE)
    edited = "# extra commentary\n" + SOURCE + "\n# trailing\n"
    assert policy_content_uri(edited) == base


def test_stable_under_whitespace_changes() -> None:
    base = policy_content_uri(SOURCE)
    # Insert extra blank lines between rules.  Don't touch the
    # rule text itself — period-as-decimal vs period-as-terminator
    # is grammar-significant.
    edited = SOURCE.replace("\n\n", "\n\n\n").replace(". ", ".  ")
    assert policy_content_uri(edited) == base


def test_stable_under_crlf_line_endings() -> None:
    base = policy_content_uri(SOURCE)
    edited = SOURCE.replace("\n", "\r\n")
    assert policy_content_uri(edited) == base


def test_stable_under_bom() -> None:
    base = policy_content_uri(SOURCE)
    assert policy_content_uri("\ufeff" + SOURCE) == base


def test_stable_via_policy_object() -> None:
    base = policy_content_uri(SOURCE)
    pol = parse_policy(SOURCE)
    assert policy_content_uri(pol) == base


def test_stable_via_bytes() -> None:
    base = policy_content_uri(SOURCE)
    assert policy_content_uri(SOURCE.encode("utf-8")) == base


# ---------------------------------------------------------------------------
# Sensitivity — semantic edits MUST change the URI
# ---------------------------------------------------------------------------


def test_changed_label_changes_uri() -> None:
    base = policy_content_uri(SOURCE)
    edited = SOURCE.replace("label(pii)", "label(creds)")
    assert policy_content_uri(edited) != base


def test_changed_decision_changes_uri() -> None:
    base = policy_content_uri(SOURCE)
    edited = SOURCE.replace("forbid label(pii)", "allow label(pii)", 1)
    assert policy_content_uri(edited) != base


def test_changed_threshold_changes_uri() -> None:
    base = policy_content_uri(SOURCE)
    edited = SOURCE.replace("0.50", "0.99")
    assert policy_content_uri(edited) != base


# ---------------------------------------------------------------------------
# Fallback — unparseable text still produces a stable digest
# ---------------------------------------------------------------------------


def test_unparseable_falls_back_to_normalised_text() -> None:
    bad = "this is :: not a valid policy @@@"
    uri1 = policy_content_uri(bad)
    uri2 = policy_content_uri(bad + "\n# comment\n")
    # Cosmetic-only edits to unparseable text still match.
    assert uri1 == uri2


def test_normalise_strips_comments_and_trailing_ws() -> None:
    a = "forbid label(pii) flow_to tool(send_email).\n"
    b = "  # leading comment\n\nforbid label(pii) flow_to tool(send_email).   \n# trailing\n\n\n"
    assert normalise_policy_source(a) == normalise_policy_source(b)


# ---------------------------------------------------------------------------
# Integration: CLI attest emits the stable URI
# ---------------------------------------------------------------------------


def test_cli_attest_uses_stable_uri(tmp_path: Path) -> None:
    """Exercise the CLI path: cosmetic policy edits → identical URI."""
    import json as _json
    import os
    from flowwarden.cli import main as cli_main

    # Drive a tiny pipeline to produce a runlog.  Re-uses the helper
    # inside the existing CLI test file.
    from tests.test_runlog_and_cli import _drive_real_pipeline

    os.environ["FLOWWARDEN_SIGNING_KEY"] = "rotate-me"
    runlog_path, _ = _drive_real_pipeline(tmp_path)

    p1 = tmp_path / "p1.fw"
    p2 = tmp_path / "p2.fw"
    p1.write_text(SOURCE, encoding="utf-8")
    # Same logical policy; whitespace + comments only.
    p2.write_text("# only comments differ\n\n" + SOURCE.replace("\n", "\n\n"),
                  encoding="utf-8")

    out1 = tmp_path / "att1.json"
    out2 = tmp_path / "att2.json"
    assert cli_main(["attest", str(runlog_path), "--policy", str(p1),
                     "--output", str(out1)]) == 0
    assert cli_main(["attest", str(runlog_path), "--policy", str(p2),
                     "--output", str(out2)]) == 0

    b1 = _json.loads(out1.read_text())
    b2 = _json.loads(out2.read_text())
    # Same canonical IR → same hex digest (basenames may differ).
    _, hex1 = parse_policy_content_uri(b1["policy_version"])
    _, hex2 = parse_policy_content_uri(b2["policy_version"])
    assert hex1 == hex2, (b1["policy_version"], b2["policy_version"])
    assert b1["policy_version"].startswith("p1.fw@sha256:")
    assert POLICY_URI_RE.match(b1["policy_version"]) is not None


def test_cli_verify_policy_match(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`flowwarden verify --policy P` rejects a mismatched policy file."""
    import os
    from flowwarden.cli import main as cli_main
    from tests.test_runlog_and_cli import _drive_real_pipeline

    os.environ["FLOWWARDEN_SIGNING_KEY"] = "rotate-me"
    runlog_path, _ = _drive_real_pipeline(tmp_path)

    pol = tmp_path / "p.fw"
    pol.write_text(SOURCE, encoding="utf-8")
    att = tmp_path / "a.json"
    assert cli_main(["attest", str(runlog_path), "--policy", str(pol),
                     "--output", str(att)]) == 0
    capsys.readouterr()

    # Matching policy verifies.
    assert cli_main(["verify", str(att), "--policy", str(pol)]) == 0

    # Cosmetic-only reformat still verifies (stability).
    pol_cosmetic = tmp_path / "p_cosmetic.fw"
    pol_cosmetic.write_text(
        "# different comments\n\n" + SOURCE.replace("\n", "\n\n"),
        encoding="utf-8",
    )
    capsys.readouterr()
    assert cli_main(["verify", str(att), "--policy", str(pol_cosmetic)]) == 0

    # Semantically different policy rejected.
    pol_other = tmp_path / "other.fw"
    pol_other.write_text(SOURCE.replace("forbid label(pii)",
                                        "allow label(pii)", 1),
                         encoding="utf-8")
    capsys.readouterr()
    assert cli_main(["verify", str(att), "--policy", str(pol_other)]) == 1
    err = capsys.readouterr().err
    assert "policy content digest mismatch" in err
