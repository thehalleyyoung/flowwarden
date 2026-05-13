"""Tests for ``flowwarden attest --batch DIR`` mode.

All tests are fully offline — no network calls, no external keys needed.
"""
from __future__ import annotations

import json
import os
import sys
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


def _run_cli(argv: list[str]) -> tuple[int, str]:
    """Run ``flowwarden`` CLI in-process and capture stdout."""
    from flowwarden.cli import main  # type: ignore[attr-defined]
    import io, contextlib

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


# ---------------------------------------------------------------------------
# batch mode: basic happy path
# ---------------------------------------------------------------------------


def test_batch_attests_all_runlogs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """--batch DIR attests every *.runlog.jsonl and writes matching *.attestation.json."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    _make_runlog(logs_dir, "run-a.runlog.jsonl", run_id="aaa")
    _make_runlog(logs_dir, "run-b.runlog.jsonl", run_id="bbb")

    rc, out = _run_cli(["attest", "--batch", str(logs_dir)])
    assert rc == 0, f"expected exit 0, got {rc}; output:\n{out}"

    # Both attestation files must exist.
    att_a = logs_dir / "run-a.attestation.json"
    att_b = logs_dir / "run-b.attestation.json"
    assert att_a.exists(), f"missing {att_a}"
    assert att_b.exists(), f"missing {att_b}"

    # Each must be valid JSON with a 'sig' field.
    for att_path in [att_a, att_b]:
        data = json.loads(att_path.read_text(encoding="utf-8"))
        assert "sig" in data, f"no 'sig' in {att_path.name}: {data}"

    assert "batch complete: 2 attested, 0 failed" in out


def test_batch_output_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """--batch DIR --output OUT_DIR writes attestations to OUT_DIR, not to src DIR."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    out_dir = tmp_path / "attestations"
    _make_runlog(logs_dir, "run-x.runlog.jsonl", run_id="xxx")

    rc, _ = _run_cli(["attest", "--batch", str(logs_dir), "--output", str(out_dir)])
    assert rc == 0

    att = out_dir / "run-x.attestation.json"
    assert att.exists(), f"attestation missing from output dir: {att}"
    # src dir must NOT contain the attestation file.
    assert not (logs_dir / "run-x.attestation.json").exists()


def test_batch_empty_dir_warns_and_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty directory produces a WARNING and exits 0 (nothing to do)."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    empty = tmp_path / "empty"
    empty.mkdir()

    import io, contextlib
    from flowwarden.cli import main  # type: ignore[attr-defined]

    stderr_buf = io.StringIO()
    stdout_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        rc = main(["attest", "--batch", str(empty)])

    assert rc == 0
    assert "WARNING" in stderr_buf.getvalue()


def test_batch_nonexistent_dir_exits_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A non-existent --batch DIR exits with code 2."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    import io, contextlib
    from flowwarden.cli import main  # type: ignore[attr-defined]

    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        rc = main(["attest", "--batch", str(tmp_path / "no_such_dir")])

    assert rc == 2
    assert "ERROR" in buf.getvalue()


def test_batch_ignores_non_runlog_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only *.runlog.jsonl files are attested; other files are left alone."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    logs_dir = tmp_path / "mixed"
    logs_dir.mkdir()
    _make_runlog(logs_dir, "run-1.runlog.jsonl", run_id="one")
    (logs_dir / "notes.txt").write_text("ignore me", encoding="utf-8")
    (logs_dir / "other.json").write_text("{}", encoding="utf-8")

    rc, out = _run_cli(["attest", "--batch", str(logs_dir)])
    assert rc == 0
    assert "batch complete: 1 attested, 0 failed" in out

    # Only the expected attestation file should have been created.
    att = logs_dir / "run-1.attestation.json"
    assert att.exists()
    assert not (logs_dir / "notes.attestation.json").exists()
    assert not (logs_dir / "other.attestation.json").exists()


# ---------------------------------------------------------------------------
# single-file mode: unchanged behaviour
# ---------------------------------------------------------------------------


def test_single_file_mode_still_works(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The original single-file positional-argument mode is unchanged."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    rl = _make_runlog(tmp_path, "run.runlog.jsonl", run_id="single")
    out = tmp_path / "run.attestation.json"

    rc, stdout = _run_cli(["attest", str(rl), "--output", str(out)])
    assert rc == 0, stdout
    assert out.exists()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "sig" in data


def test_single_file_mode_missing_output_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Single-file mode with no --output exits 2 with an error message."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    rl = _make_runlog(tmp_path, "run.runlog.jsonl")

    import io, contextlib
    from flowwarden.cli import main  # type: ignore[attr-defined]

    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        rc = main(["attest", str(rl)])

    assert rc == 2
    assert "ERROR" in buf.getvalue()


def test_single_file_mode_missing_runlog_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Single-file mode with no runlog positional arg exits 2 with an error message."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    import io, contextlib
    from flowwarden.cli import main  # type: ignore[attr-defined]

    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        rc = main(["attest", "--output", str(tmp_path / "out.json")])

    assert rc == 2
    assert "ERROR" in buf.getvalue()


# ---------------------------------------------------------------------------
# batch mode: partial failure
# ---------------------------------------------------------------------------


def test_batch_partial_failure_exits_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If one runlog fails to attest, batch exits 1 but continues processing others."""
    monkeypatch.setenv("FLOWWARDEN_SIGNING_KEY", "test-secret")

    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    good = _make_runlog(logs_dir, "good.runlog.jsonl", run_id="good")
    bad = logs_dir / "bad.runlog.jsonl"
    bad.write_text("NOT VALID JSON\n", encoding="utf-8")

    import io, contextlib
    from flowwarden.cli import main  # type: ignore[attr-defined]

    stderr_buf = io.StringIO()
    stdout_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        rc = main(["attest", "--batch", str(logs_dir)])

    assert rc == 1, f"expected exit 1 on partial failure, got {rc}"
    # The good one should still have been written.
    assert (logs_dir / "good.attestation.json").exists()
    # The bad one should not.
    assert not (logs_dir / "bad.attestation.json").exists()
    assert "FAIL" in stderr_buf.getvalue()
