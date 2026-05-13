"""Tests for ``flowwarden verify --batch DIR`` mode.

All tests are fully offline — no network calls, no external keys needed.
"""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import pytest

from flowwarden.runlog import RunLog


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _make_runlog(tmp_path: Path, name: str, run_id: str = "abc") -> Path:
    """Write a minimal *.runlog.jsonl file and return its path."""
    log = RunLog()
    log.append(event="run_start", run_id=run_id, policy_version="policy.fw@v0", ts=0.0)
    log.append(
        event="tool_call",
        step=1,
        node_id="t1",
        name="lookup",
        labels_in=[],
        labels_out=["pii"],
        policy_decision="ALLOW",
        byte_range=[0, 10],
        ts=0.1,
    )
    log.append(
        event="run_end",
        run_id=run_id,
        graph_hash="sha256:0",
        response_text="hello",
        ts=0.2,
    )
    rl_path = tmp_path / name
    log.write(rl_path)
    return rl_path


def _attest(tmp_path: Path, run_id: str = "abc") -> Path:
    """Create a signed attestation and return its path."""
    from flowwarden.cli import main  # type: ignore[attr-defined]

    rl = _make_runlog(tmp_path, f"{run_id}.runlog.jsonl", run_id=run_id)
    out = tmp_path / f"{run_id}.attestation.json"
    buf = io.StringIO()
    import os

    old_env = os.environ.get("FLOWWARDEN_SIGNING_KEY")
    os.environ["FLOWWARDEN_SIGNING_KEY"] = "test-secret"
    try:
        with contextlib.redirect_stdout(buf):
            rc = main(["attest", str(rl), "--output", str(out)])
        assert rc == 0, f"attest failed: {buf.getvalue()}"
    finally:
        if old_env is None:
            os.environ.pop("FLOWWARDEN_SIGNING_KEY", None)
        else:
            os.environ["FLOWWARDEN_SIGNING_KEY"] = old_env
    return out


def _run_cli(argv: list[str]) -> tuple[int, str]:
    """Run ``flowwarden`` CLI in-process and capture stdout."""
    from flowwarden.cli import main  # type: ignore[attr-defined]

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


# ---------------------------------------------------------------------------
# batch mode: happy path
# ---------------------------------------------------------------------------


def test_batch_verifies_all_attestations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--batch DIR verifies every *.attestation.json and exits 0 on all-pass."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    att_dir = tmp_path / "atts"
    att_dir.mkdir()
    _attest(att_dir, "run-a")
    _attest(att_dir, "run-b")

    rc, out = _run_cli(["verify", "--batch", str(att_dir)])
    assert rc == 0, f"expected exit 0, got {rc}; output:\n{out}"
    assert "batch complete: 2 verified, 0 failed" in out
    assert "OK: run-a.attestation.json verified" in out
    assert "OK: run-b.attestation.json verified" in out


def test_batch_empty_dir_warns_and_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty directory emits a WARNING and exits 0."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    empty = tmp_path / "empty"
    empty.mkdir()

    stderr_buf = io.StringIO()
    stdout_buf = io.StringIO()
    from flowwarden.cli import main  # type: ignore[attr-defined]

    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        rc = main(["verify", "--batch", str(empty)])

    assert rc == 0
    assert "WARNING" in stderr_buf.getvalue()


def test_batch_nonexistent_dir_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A non-existent --batch DIR exits with code 2."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    from flowwarden.cli import main  # type: ignore[attr-defined]

    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        rc = main(["verify", "--batch", str(tmp_path / "no_such_dir")])

    assert rc == 2
    assert "ERROR" in buf.getvalue()


def test_batch_ignores_non_attestation_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only *.attestation.json files are verified; others are silently skipped."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    att_dir = tmp_path / "mixed"
    att_dir.mkdir()
    _attest(att_dir, "run-1")
    (att_dir / "notes.txt").write_text("ignore me", encoding="utf-8")
    (att_dir / "other.json").write_text("{}", encoding="utf-8")

    rc, out = _run_cli(["verify", "--batch", str(att_dir)])
    assert rc == 0
    assert "batch complete: 1 verified, 0 failed" in out


def test_batch_partial_failure_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If one attestation fails, batch exits 1 but continues processing others."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    att_dir = tmp_path / "atts"
    att_dir.mkdir()
    _attest(att_dir, "good")

    # Write a tampered attestation: valid JSON but wrong sig.
    bad = att_dir / "bad.attestation.json"
    bad.write_text(json.dumps({"sig": "deadbeef", "body": "{}"}), encoding="utf-8")

    stderr_buf = io.StringIO()
    stdout_buf = io.StringIO()
    from flowwarden.cli import main  # type: ignore[attr-defined]

    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        rc = main(["verify", "--batch", str(att_dir)])

    assert rc == 1, f"expected exit 1 on partial failure, got {rc}"
    assert "FAIL" in stderr_buf.getvalue()
    # The good one should still have been reported OK.
    assert "OK: good.attestation.json" in stdout_buf.getvalue()


def test_batch_all_fail_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """All-fail batch exits 1 with N=0 verified."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    att_dir = tmp_path / "atts"
    att_dir.mkdir()
    (att_dir / "a.attestation.json").write_text(
        json.dumps({"sig": "badhash", "body": "{}"}), encoding="utf-8"
    )

    stderr_buf = io.StringIO()
    stdout_buf = io.StringIO()
    from flowwarden.cli import main  # type: ignore[attr-defined]

    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        rc = main(["verify", "--batch", str(att_dir)])

    assert rc == 1
    assert "batch complete: 0 verified, 1 failed" in stdout_buf.getvalue()


# ---------------------------------------------------------------------------
# single-file mode: unchanged behaviour
# ---------------------------------------------------------------------------


def test_single_file_mode_still_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The original single-file mode is unchanged."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    att = _attest(tmp_path, "single")
    rc, out = _run_cli(["verify", str(att)])
    assert rc == 0, out
    assert "OK:" in out


def test_single_file_bad_sig_exits_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Single-file mode with a tampered sig exits 1."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "wrong-secret")

    # Attest with one key, then verify with a different one.
    import os

    os.environ["FLOWWARDEN_SIGNING_KEY"] = "original-secret"
    att = _attest(tmp_path, "tampered")
    os.environ["FLOWWARDEN_SIGNING_KEY"] = "wrong-secret"

    stderr_buf = io.StringIO()
    from flowwarden.cli import main  # type: ignore[attr-defined]

    with contextlib.redirect_stderr(stderr_buf):
        rc = main(["verify", str(att)])

    assert rc == 1
    assert "FAIL" in stderr_buf.getvalue()
