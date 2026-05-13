"""Tests for ``flowwarden spec validate --recursive DIR`` (100_STEPS step 124).

Verifies:
* ``--recursive DIR`` collects all *.json files under DIR and validates them.
* A directory containing only valid golden fixtures returns exit code 0.
* A directory containing at least one invalid fixture returns exit code 1.
* The invalid fixture directory under ``tests/fixtures/spec/invalid/`` causes
  a non-zero exit when validated with an explicit ``--bundle`` override.
* ``--recursive`` combined with ``--json`` emits a JSON array with one entry
  per file.
* An empty directory (no *.json files) returns exit code 2 (no files found).
* Passing a non-existent path to ``--recursive`` returns exit code 2.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from flowwarden.cli import main

GOLDEN_DIR = Path(__file__).parent / "fixtures" / "spec" / "v1"
INVALID_DIR = Path(__file__).parent / "fixtures" / "spec" / "invalid"

BUNDLE_KINDS = [
    "provenance_graph",
    "attestation",
    "static_report",
    "runlog",
    "replay_trace",
]


# ---------------------------------------------------------------------------
# --recursive with all-valid directory
# ---------------------------------------------------------------------------


class TestRecursiveValidDirectory:
    def test_all_golden_pass(self, tmp_path: Path, capsys):
        """A directory of valid golden fixtures should exit 0 with all OK."""
        for kind in ["provenance_graph"]:
            shutil.copy(GOLDEN_DIR / f"{kind}.golden.json", tmp_path / f"{kind}.json")
        rc = main(["spec", "validate", "--recursive", str(tmp_path), "--bundle", "provenance_graph"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "OK" in out

    def test_multiple_valid_json_files(self, tmp_path: Path, capsys):
        golden = json.loads((GOLDEN_DIR / "provenance_graph.golden.json").read_text())
        for i in range(3):
            (tmp_path / f"file{i}.json").write_text(json.dumps(golden))
        rc = main(["spec", "validate", "--recursive", str(tmp_path), "--bundle", "provenance_graph"])
        assert rc == 0
        out = capsys.readouterr().out
        assert out.count("OK") == 3

    def test_recurses_into_subdirectories(self, tmp_path: Path, capsys):
        golden = json.loads((GOLDEN_DIR / "provenance_graph.golden.json").read_text())
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "deep.json").write_text(json.dumps(golden))
        rc = main(["spec", "validate", "--recursive", str(tmp_path), "--bundle", "provenance_graph"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "deep.json" in out

    def test_json_output_array_length(self, tmp_path: Path, capsys):
        golden = json.loads((GOLDEN_DIR / "provenance_graph.golden.json").read_text())
        for i in range(2):
            (tmp_path / f"f{i}.json").write_text(json.dumps(golden))
        rc = main(["spec", "validate", "--recursive", str(tmp_path), "--bundle", "provenance_graph", "--json"])
        assert rc == 0
        results = json.loads(capsys.readouterr().out)
        assert isinstance(results, list)
        assert len(results) == 2
        assert all(r["valid"] is True for r in results)
        assert all(r["errors"] == [] for r in results)


# ---------------------------------------------------------------------------
# --recursive with invalid fixtures directory
# ---------------------------------------------------------------------------


class TestRecursiveInvalidDirectory:
    def test_invalid_dir_exits_1(self, tmp_path: Path, capsys):
        """A directory with invalid bundles should exit 1."""
        src = INVALID_DIR / "provenance_graph_missing_required.json"
        shutil.copy(src, tmp_path / "bad.json")
        rc = main(["spec", "validate", "--recursive", str(tmp_path), "--bundle", "provenance_graph"])
        assert rc == 1
        out = capsys.readouterr().out
        assert "FAIL" in out

    def test_mixed_valid_invalid(self, tmp_path: Path, capsys):
        """Mix of valid and invalid files: exit 1, both OK and FAIL in output."""
        golden = json.loads((GOLDEN_DIR / "provenance_graph.golden.json").read_text())
        (tmp_path / "good.json").write_text(json.dumps(golden))
        bad_src = INVALID_DIR / "provenance_graph_missing_required.json"
        shutil.copy(bad_src, tmp_path / "bad.json")
        rc = main(["spec", "validate", "--recursive", str(tmp_path), "--bundle", "provenance_graph"])
        assert rc == 1
        out = capsys.readouterr().out
        assert "OK" in out
        assert "FAIL" in out

    def test_invalid_dir_json_output(self, tmp_path: Path, capsys):
        src = INVALID_DIR / "provenance_graph_missing_required.json"
        shutil.copy(src, tmp_path / "bad.json")
        rc = main(["spec", "validate", "--recursive", str(tmp_path), "--bundle", "provenance_graph", "--json"])
        assert rc == 1
        results = json.loads(capsys.readouterr().out)
        assert len(results) == 1
        assert results[0]["valid"] is False
        assert len(results[0]["errors"]) > 0

    def test_not_valid_json_file(self, tmp_path: Path, capsys):
        shutil.copy(INVALID_DIR / "not_valid_json.json", tmp_path / "garbage.json")
        rc = main(["spec", "validate", "--recursive", str(tmp_path), "--bundle", "provenance_graph"])
        assert rc == 1
        out = capsys.readouterr().out
        assert "FAIL" in out


# ---------------------------------------------------------------------------
# Invalid fixture directory smoke tests (validate each file individually)
# ---------------------------------------------------------------------------


INVALID_FIXTURES = [
    ("provenance_graph_missing_required.json", "provenance_graph"),
    ("provenance_graph_bad_type.json", "provenance_graph"),
    ("attestation_missing_required.json", "attestation"),
    ("static_report_missing_required.json", "static_report"),
    ("replay_trace_missing_required.json", "replay_trace"),
    ("not_valid_json.json", "provenance_graph"),
]


@pytest.mark.parametrize("filename,kind", INVALID_FIXTURES)
def test_invalid_fixture_rejected(filename: str, kind: str, capsys):
    """Every invalid fixture must be rejected by the validator."""
    path = str(INVALID_DIR / filename)
    rc = main(["spec", "validate", path, "--bundle", kind])
    assert rc == 1, f"{filename} should have been rejected but was accepted"
    out = capsys.readouterr().out
    assert "FAIL" in out


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


class TestRecursiveEdgeCases:
    def test_empty_directory_exits_2(self, tmp_path: Path, capsys):
        """An empty directory (no *.json) should exit 2 (no files)."""
        rc = main(["spec", "validate", "--recursive", str(tmp_path)])
        assert rc == 2

    def test_nonexistent_directory_exits_2(self, tmp_path: Path, capsys):
        missing = str(tmp_path / "does_not_exist")
        rc = main(["spec", "validate", "--recursive", missing])
        assert rc == 2

    def test_no_paths_no_recursive_exits_2(self, capsys):
        rc = main(["spec", "validate"])
        assert rc == 2

    def test_only_non_json_files_exits_2(self, tmp_path: Path, capsys):
        """A directory with only non-.json files should exit 2."""
        (tmp_path / "file.txt").write_text("hello")
        (tmp_path / "file.yaml").write_text("key: value")
        rc = main(["spec", "validate", "--recursive", str(tmp_path)])
        assert rc == 2

    def test_recursive_and_explicit_paths_combined(self, tmp_path: Path, capsys):
        """Explicit PATH args plus --recursive should validate both."""
        golden = json.loads((GOLDEN_DIR / "provenance_graph.golden.json").read_text())
        sub = tmp_path / "sub"
        sub.mkdir()
        f1 = tmp_path / "explicit.json"
        f2 = sub / "recursive.json"
        f1.write_text(json.dumps(golden))
        f2.write_text(json.dumps(golden))
        rc = main([
            "spec", "validate",
            str(f1),
            "--recursive", str(sub),
            "--bundle", "provenance_graph",
        ])
        assert rc == 0
        out = capsys.readouterr().out
        assert "explicit.json" in out
        assert "recursive.json" in out
