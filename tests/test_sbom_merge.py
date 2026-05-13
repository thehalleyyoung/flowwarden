"""Tests for scripts/sbom/_merge_cdx.py (step 17) and
scripts/sbom/merge.py (step 95).

Step 17: Cargo-workspace CycloneDX merger:
  * dedupe by ``bom-ref`` / ``purl`` / ``name``,
  * union ``dependencies`` arrays,
  * preserve ``specVersion`` from inputs,
  * still emit a valid CycloneDX 1.5 envelope when given multiple files.

Step 95: flowwarden multi-run audit-pack CycloneDX-AI BOM merger:
  * each attestation becomes one ``application`` component,
  * ``label_inheritance`` entries are deduped across runs (with run_ids),
  * ``policy_decisions`` are merged with per-run annotation,
  * duplicate run_ids with identical content collapse; conflicting content errors,
  * works from plain JSON files and from signed audit-pack tarballs.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import tarfile as _tarfile

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
MERGE_PY = REPO_ROOT / "scripts" / "sbom" / "_merge_cdx.py"


def _load_merge_module():
    spec = importlib.util.spec_from_file_location("_merge_cdx", MERGE_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_bom(path: pathlib.Path, name: str, components: list[dict], deps: list[dict]) -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "serialNumber": f"urn:uuid:00000000-0000-0000-0000-{abs(hash(name)) % 10**12:012d}",
        "metadata": {
            "component": {
                "type": "library",
                "name": name,
                "bom-ref": f"pkg:cargo/{name}@0.0.1",
            }
        },
        "components": components,
        "dependencies": deps,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bom), encoding="utf-8")


def test_merge_dedupes_components_and_unions_deps(tmp_path: pathlib.Path) -> None:
    crate_a = tmp_path / "crateA" / "out.cdx.json"
    crate_b = tmp_path / "crateB" / "out.cdx.json"

    _write_bom(
        crate_a,
        "crate_a",
        components=[
            {"type": "library", "name": "shared", "bom-ref": "pkg:cargo/shared@1.0.0"},
            {"type": "library", "name": "only-in-a", "bom-ref": "pkg:cargo/only-in-a@1.0.0"},
        ],
        deps=[{"ref": "pkg:cargo/crate_a@0.0.1", "dependsOn": ["pkg:cargo/shared@1.0.0"]}],
    )
    _write_bom(
        crate_b,
        "crate_b",
        components=[
            {"type": "library", "name": "shared", "bom-ref": "pkg:cargo/shared@1.0.0"},
            {"type": "library", "name": "only-in-b", "bom-ref": "pkg:cargo/only-in-b@1.0.0"},
        ],
        deps=[
            {
                "ref": "pkg:cargo/crate_a@0.0.1",
                "dependsOn": ["pkg:cargo/only-in-b@1.0.0"],
            }
        ],
    )

    out = tmp_path / "merged.cdx.json"
    merge = _load_merge_module()
    rc = merge.merge(tmp_path, "out.cdx.json", "flowwarden-core", out)
    assert rc == 0, "merge should succeed"

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.5"
    assert data["metadata"]["component"]["name"] == "flowwarden-core"

    refs = {c.get("bom-ref") for c in data["components"]}
    # `shared` appears in both inputs but should only be in the output once.
    assert "pkg:cargo/shared@1.0.0" in refs
    assert "pkg:cargo/only-in-a@1.0.0" in refs
    assert "pkg:cargo/only-in-b@1.0.0" in refs
    shared_count = sum(
        1 for c in data["components"] if c.get("bom-ref") == "pkg:cargo/shared@1.0.0"
    )
    assert shared_count == 1, f"expected dedupe to 1, got {shared_count}"

    # The two crate_a dependsOn arrays should have been unioned.
    crate_a_deps = next(
        d for d in data["dependencies"] if d["ref"] == "pkg:cargo/crate_a@0.0.1"
    )
    assert set(crate_a_deps["dependsOn"]) == {
        "pkg:cargo/shared@1.0.0",
        "pkg:cargo/only-in-b@1.0.0",
    }

    # Tooling provenance is recorded so consumers can see how the BOM
    # was assembled.
    tool_names = {t.get("name") for t in data["metadata"]["tools"]}
    assert "scripts/sbom/_merge_cdx.py" in tool_names


def test_merge_no_inputs_errors(tmp_path: pathlib.Path) -> None:
    merge = _load_merge_module()
    rc = merge.merge(tmp_path, "out.cdx.json", "empty", tmp_path / "x.json")
    assert rc == 2


def test_cli_invocation(tmp_path: pathlib.Path) -> None:
    # End-to-end check that the script is runnable as a CLI.
    crate = tmp_path / "c" / "out.cdx.json"
    _write_bom(crate, "c", [], [])
    out = tmp_path / "merged.cdx.json"
    result = subprocess.run(
        [
            sys.executable,
            str(MERGE_PY),
            "--root",
            str(tmp_path),
            "--pattern",
            "out.cdx.json",
            "--label",
            "demo",
            "--out",
            str(out),
        ],
        check=True,
    )
    assert result.returncode == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["component"]["name"] == "demo"


# ══════════════════════════════════════════════════════════════════════════════
# Step 95 — scripts/sbom/merge.py  (CycloneDX-AI multi-run audit BOM merger)
# ══════════════════════════════════════════════════════════════════════════════

MERGE_AI_PY = REPO_ROOT / "scripts" / "sbom" / "merge.py"


def _load_merge_ai_module():
    spec = importlib.util.spec_from_file_location("merge_ai", MERGE_AI_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_attestation(
    run_id: str,
    label_inheritance: list | None = None,
    policy_decisions: list | None = None,
    policy_version: str = "test@v1",
) -> dict:
    return {
        "schema": "cyclonedx-ai/1.0-flowwarden",
        "run_id": run_id,
        "response_hash": "sha256:" + hashlib.sha256(run_id.encode()).hexdigest(),
        "provenance_graph_hash": "sha256:beef",
        "policy_version": policy_version,
        "label_inheritance": label_inheritance or [],
        "policy_decisions": policy_decisions or [],
        "signer": "did:key:flowwarden-test",
        "sig": "",
    }


def _write_attestation_file(path: pathlib.Path, run_id: str, **kwargs) -> dict:
    att = _make_attestation(run_id, **kwargs)
    path.write_text(json.dumps(att, indent=2), encoding="utf-8")
    return att


# ── basic happy path ──────────────────────────────────────────────────────────


def test_merge_ai_basic_components(tmp_path: pathlib.Path) -> None:
    """Three attestation files → three components, correct bomFormat."""
    for i in range(1, 4):
        _write_attestation_file(tmp_path / f"run{i}.attestation.json", f"run-{i:03d}")

    m = _load_merge_ai_module()
    paths = sorted(tmp_path.glob("*.attestation.json"))
    attestations = m.load_from_inputs(paths)
    bom = m.merge_attestations(attestations, "my-audit-pack")

    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert bom["metadata"]["component"]["name"] == "my-audit-pack"

    refs = {c["bom-ref"] for c in bom["components"]}
    assert refs == {"run:run-001", "run:run-002", "run:run-003"}

    # run count metadata
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["flowwarden:run_count"] == "3"
    assert set(props["flowwarden:merged_run_ids"].split(",")) == {
        "run-001",
        "run-002",
        "run-003",
    }


def test_merge_ai_component_properties(tmp_path: pathlib.Path) -> None:
    """Component properties carry attestation metadata."""
    att = _write_attestation_file(
        tmp_path / "r.attestation.json",
        "run-abc",
        policy_version="v2",
    )
    m = _load_merge_ai_module()
    attestations = m.load_from_inputs([tmp_path / "r.attestation.json"])
    bom = m.merge_attestations(attestations, "test")

    comp = bom["components"][0]
    prop_map = {p["name"]: p["value"] for p in comp["properties"]}
    assert prop_map["flowwarden:run_id"] == "run-abc"
    assert prop_map["flowwarden:policy_version"] == "v2"
    assert prop_map["flowwarden:response_hash"] == att["response_hash"]


def test_merge_ai_label_inheritance_dedup(tmp_path: pathlib.Path) -> None:
    """Identical label_inheritance entries are deduplicated across runs."""
    shared_li = {"source": "tool:fetch", "label": "pii", "level": "confidential"}
    _write_attestation_file(
        tmp_path / "a.attestation.json",
        "run-A",
        label_inheritance=[shared_li, {"source": "only-a", "label": "internal"}],
    )
    _write_attestation_file(
        tmp_path / "b.attestation.json",
        "run-B",
        label_inheritance=[shared_li, {"source": "only-b", "label": "secret"}],
    )

    m = _load_merge_ai_module()
    attestations = m.load_from_inputs(sorted(tmp_path.glob("*.attestation.json")))
    bom = m.merge_attestations(attestations, "test")

    li_prop = next(p for p in bom["properties"] if p["name"] == "flowwarden:label_inheritance")
    li_entries = json.loads(li_prop["value"])

    # shared entry appears once but references both runs
    shared_entries = [e for e in li_entries if e.get("source") == "tool:fetch"]
    assert len(shared_entries) == 1
    assert set(shared_entries[0]["_run_ids"]) == {"run-A", "run-B"}

    # unique entries present
    sources = {e["source"] for e in li_entries}
    assert "only-a" in sources and "only-b" in sources


def test_merge_ai_policy_decisions_annotated(tmp_path: pathlib.Path) -> None:
    """Policy decisions are wrapped with their originating run_id."""
    dec = {"rule": "forbid-pii-email", "fired": True, "label": "pii"}
    _write_attestation_file(
        tmp_path / "r.attestation.json", "run-X", policy_decisions=[dec]
    )

    m = _load_merge_ai_module()
    attestations = m.load_from_inputs([tmp_path / "r.attestation.json"])
    bom = m.merge_attestations(attestations, "test")

    dec_prop = next(p for p in bom["properties"] if p["name"] == "flowwarden:policy_decisions")
    decisions = json.loads(dec_prop["value"])
    assert len(decisions) == 1
    assert decisions[0]["run_id"] == "run-X"
    assert decisions[0]["decision"] == dec


def test_merge_ai_duplicate_identical_run_id_collapsed(tmp_path: pathlib.Path) -> None:
    """Identical duplicate run_ids are silently collapsed to one component."""
    att = _make_attestation("run-DUP")
    p1 = tmp_path / "a.attestation.json"
    p2 = tmp_path / "b.attestation.json"
    p1.write_text(json.dumps(att), encoding="utf-8")
    p2.write_text(json.dumps(att), encoding="utf-8")

    m = _load_merge_ai_module()
    attestations = m.load_from_inputs([p1, p2])
    bom = m.merge_attestations(attestations, "test")

    assert len(bom["components"]) == 1
    assert bom["components"][0]["bom-ref"] == "run:run-DUP"


def test_merge_ai_conflicting_run_id_raises(tmp_path: pathlib.Path) -> None:
    """Conflicting attestations for the same run_id raise ValueError."""
    att1 = _make_attestation("run-CONFLICT")
    att2 = dict(att1)
    att2["response_hash"] = "sha256:totally-different"

    p1 = tmp_path / "a.attestation.json"
    p2 = tmp_path / "b.attestation.json"
    p1.write_text(json.dumps(att1), encoding="utf-8")
    p2.write_text(json.dumps(att2), encoding="utf-8")

    m = _load_merge_ai_module()
    attestations = m.load_from_inputs([p1, p2])

    with pytest.raises(ValueError, match="Conflicting attestations"):
        m.merge_attestations(attestations, "test")


def test_merge_ai_validation_rejects_bad_schema(tmp_path: pathlib.Path) -> None:
    """load_from_inputs raises AttestationValidationError for wrong schema."""
    bad = _make_attestation("run-BAD")
    bad["schema"] = "cyclonedx/1.5"
    p = tmp_path / "bad.attestation.json"
    p.write_text(json.dumps(bad), encoding="utf-8")

    m = _load_merge_ai_module()
    with pytest.raises(m.AttestationValidationError, match="schema"):
        m.load_from_inputs([p])


def test_merge_ai_validation_rejects_missing_run_id(tmp_path: pathlib.Path) -> None:
    """load_from_inputs raises for missing run_id."""
    bad = _make_attestation("")  # empty run_id
    p = tmp_path / "bad.attestation.json"
    p.write_text(json.dumps(bad), encoding="utf-8")

    m = _load_merge_ai_module()
    with pytest.raises(m.AttestationValidationError, match="run_id"):
        m.load_from_inputs([p])


def test_merge_ai_output_is_deterministic(tmp_path: pathlib.Path) -> None:
    """Merging the same inputs twice produces identical JSON output."""
    for i in range(1, 4):
        _write_attestation_file(tmp_path / f"run{i}.attestation.json", f"run-{i:03d}")

    m = _load_merge_ai_module()
    paths = sorted(tmp_path.glob("*.attestation.json"))

    bom1 = m.merge_attestations(m.load_from_inputs(paths), "pack")
    bom2 = m.merge_attestations(m.load_from_inputs(paths), "pack")

    assert json.dumps(bom1, sort_keys=True) == json.dumps(bom2, sort_keys=True)


# ── audit pack tarball input ──────────────────────────────────────────────────

def _build_audit_pack(tmp_path: pathlib.Path, run_ids: list[str]) -> pathlib.Path:
    """Build a minimal audit-pack tarball (no signing) from a list of run_ids."""
    pack = tmp_path / "pack.tar.gz"
    entries = []

    for run_id in run_ids:
        att = _make_attestation(run_id)
        att_bytes = json.dumps(att).encode("utf-8")
        archive_path = f"attestations/{run_id}.attestation.json"
        entries.append((archive_path, att_bytes))

    # Build manifest
    contents = [
        {
            "archive_path": ap,
            "kind": "attestation",
            "sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
            "size_bytes": len(data),
        }
        for ap, data in entries
    ]
    runs = [
        {"run_id": rid, "runlog": None, "attestation": f"attestations/{rid}.attestation.json"}
        for rid in run_ids
    ]
    manifest_body = {
        "schema": "flowwarden.audit_pack.v1",
        "pack_id": "test-pack-id",
        "created_at": "2026-01-01T00:00:00+00:00",
        "flowwarden_version": "0.1.0",
        "runs": runs,
        "orphan_attestations": [],
        "policies": [],
        "calibration_files": [],
        "contents": contents,
    }
    manifest_doc = {"manifest": manifest_body, "signature_chain": []}
    manifest_bytes = json.dumps(manifest_doc, sort_keys=True, indent=2).encode("utf-8")

    with _tarfile.open(pack, "w:gz") as tf:
        ti = _tarfile.TarInfo(name="manifest.json")
        ti.size = len(manifest_bytes)
        tf.addfile(ti, io.BytesIO(manifest_bytes))
        for ap, data in entries:
            ti = _tarfile.TarInfo(name=ap)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    return pack


def test_merge_ai_from_pack(tmp_path: pathlib.Path) -> None:
    """load_from_pack extracts attestations correctly from an audit pack."""
    pack = _build_audit_pack(tmp_path, ["run-001", "run-002"])
    m = _load_merge_ai_module()
    attestations = m.load_from_pack(pack)
    assert len(attestations) == 2
    run_ids = {att["run_id"] for _, att in attestations}
    assert run_ids == {"run-001", "run-002"}


def test_merge_ai_from_pack_hash_mismatch(tmp_path: pathlib.Path) -> None:
    """load_from_pack raises ValueError if a file hash doesn't match manifest."""
    pack = _build_audit_pack(tmp_path, ["run-001"])

    # Corrupt the attestation after building the pack
    with _tarfile.open(pack, "r:gz") as orig_tf:
        members = orig_tf.getmembers()
        member_data = {}
        for m_info in members:
            fh = orig_tf.extractfile(m_info)
            member_data[m_info.name] = fh.read() if fh else b""

    # Tamper with the attestation content
    att_key = "attestations/run-001.attestation.json"
    member_data[att_key] = b'{"schema":"cyclonedx-ai/1.0-flowwarden","run_id":"run-001-TAMPERED","response_hash":"sha256:bad","provenance_graph_hash":"sha256:bad","label_inheritance":[],"policy_decisions":[]}'

    tampered_pack = tmp_path / "tampered.tar.gz"
    with _tarfile.open(tampered_pack, "w:gz") as tf:
        for name, data in member_data.items():
            ti = _tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    m = _load_merge_ai_module()
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        m.load_from_pack(tampered_pack)


def test_merge_ai_from_pack_missing_manifest(tmp_path: pathlib.Path) -> None:
    """load_from_pack raises ValueError for a tarball with no manifest.json."""
    pack = tmp_path / "nomanifest.tar.gz"
    att = _make_attestation("run-X")
    att_bytes = json.dumps(att).encode("utf-8")
    with _tarfile.open(pack, "w:gz") as tf:
        ti = _tarfile.TarInfo(name="attestations/run-X.attestation.json")
        ti.size = len(att_bytes)
        tf.addfile(ti, io.BytesIO(att_bytes))

    m = _load_merge_ai_module()
    with pytest.raises(ValueError, match="missing"):
        m.load_from_pack(pack)


# ── CLI ───────────────────────────────────────────────────────────────────────

def test_merge_ai_cli_from_inputs(tmp_path: pathlib.Path) -> None:
    """CLI: merge three attestation files and verify the BOM output."""
    for i in range(1, 4):
        _write_attestation_file(tmp_path / f"run{i}.attestation.json", f"run-{i:03d}")

    out = tmp_path / "merged.cdx.json"
    result = subprocess.run(
        [
            sys.executable,
            str(MERGE_AI_PY),
            "--inputs",
            str(tmp_path / "run1.attestation.json"),
            str(tmp_path / "run2.attestation.json"),
            str(tmp_path / "run3.attestation.json"),
            "--label",
            "test-audit",
            "--out",
            str(out),
        ],
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode()
    bom = json.loads(out.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["metadata"]["component"]["name"] == "test-audit"
    assert len(bom["components"]) == 3


def test_merge_ai_cli_from_pack(tmp_path: pathlib.Path) -> None:
    """CLI: merge from an audit pack tarball."""
    pack = _build_audit_pack(tmp_path, ["run-A", "run-B"])
    out = tmp_path / "merged.cdx.json"
    result = subprocess.run(
        [
            sys.executable,
            str(MERGE_AI_PY),
            "--pack",
            str(pack),
            "--label",
            "pack-test",
            "--out",
            str(out),
        ],
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode()
    bom = json.loads(out.read_text(encoding="utf-8"))
    assert len(bom["components"]) == 2


def test_merge_ai_cli_no_inputs_errors(tmp_path: pathlib.Path) -> None:
    """CLI: exits with error when no attestations found."""
    # Empty pack
    pack = tmp_path / "empty.tar.gz"
    manifest_body = {
        "schema": "flowwarden.audit_pack.v1",
        "pack_id": "x",
        "created_at": "2026-01-01T00:00:00+00:00",
        "flowwarden_version": "0.1.0",
        "runs": [],
        "orphan_attestations": [],
        "policies": [],
        "calibration_files": [],
        "contents": [],
    }
    manifest_doc = {"manifest": manifest_body, "signature_chain": []}
    manifest_bytes = json.dumps(manifest_doc).encode("utf-8")
    with _tarfile.open(pack, "w:gz") as tf:
        ti = _tarfile.TarInfo(name="manifest.json")
        ti.size = len(manifest_bytes)
        tf.addfile(ti, io.BytesIO(manifest_bytes))

    out = tmp_path / "out.cdx.json"
    result = subprocess.run(
        [
            sys.executable,
            str(MERGE_AI_PY),
            "--pack",
            str(pack),
            "--label",
            "x",
            "--out",
            str(out),
        ],
        capture_output=True,
    )
    assert result.returncode != 0


def test_merge_ai_cli_mutually_exclusive_args(tmp_path: pathlib.Path) -> None:
    """CLI: --inputs and --pack are mutually exclusive."""
    p = tmp_path / "x.json"
    p.write_text("{}", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            str(MERGE_AI_PY),
            "--inputs",
            str(p),
            "--pack",
            str(p),
            "--label",
            "x",
            "--out",
            str(tmp_path / "out.cdx.json"),
        ],
        capture_output=True,
    )
    assert result.returncode != 0
