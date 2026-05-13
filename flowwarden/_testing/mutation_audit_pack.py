"""Mutation-testing harness for the audit-pack module (100_STEPS.md §116).

Companion to ``flowwarden/_testing/mutation_policy.py`` — same shape,
different target. Step 116 calls out nine security-critical mutations in
``flowwarden/audit_pack.py`` that the test suite must detect:

1. **Signature-absent pack accepted** — ``verify_audit_pack`` returns
   ``True`` when no signature chain is present.
2. **Corrupted signature accepted** — ``verify_audit_pack`` ignores
   ``verify_chain`` and always returns ``True``.
3. **Missing attestation check disabled** — a run log with no matching
   attestation does not raise when ``allow_missing_attestations=False``.
4. **SHA-256 hash hardcoded to zeros** — content-integrity hashes become
   meaningless; a verifier comparing manifest digests to re-computed
   hashes would accept tampered artefacts.
5. **Path-traversal guard removed** — ``..`` components in archive paths
   are no longer rejected, enabling a crafted pack to overwrite files
   outside the extraction directory.
6. **Symlink exclusion removed** — symlinks inside the log directory are
   included in the pack, which can leak unintended files.
7. **Orphan attestation detection inverted** — attestations whose
   ``run_id`` is present in the run list (not orphans) are reported as
   orphans, and true orphans are silently swallowed.
8. **Signing path disabled** — packs built with a key are not signed;
   ``result.signed`` is always ``False``.
9. **Run count includes anonymous runs** — the ``run_count`` field counts
   run logs whose ``run_id`` could not be parsed, inflating the metric.

How it works
------------

Same design as ``mutation_policy.py``: each mutation is a text-level
``(needle, replacement)`` patch applied to ``audit_pack.py`` in memory.
A fresh module is loaded under a synthetic name via ``importlib.util``
so the real ``flowwarden.audit_pack`` is never disturbed. Killer
fixtures call into the freshly-loaded module and compare the result
against the unmutated baseline; any divergence (including raised
exceptions) kills the mutation.

Filesystem-heavy fixtures use ``tempfile.TemporaryDirectory`` and are
fully self-contained.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import types
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import flowwarden.audit_pack as _real_ap

# ---------------------------------------------------------------------------
# Re-use the common harness primitives from mutation_policy.
# ---------------------------------------------------------------------------
from flowwarden._testing.mutation_policy import (  # noqa: E402
    Mutation,
    MutationApplyError,
    MutationReport,
    Killer,
    FixtureOutcome,
    FixtureResult,
    apply_mutation,
)


_AUDIT_PACK_PATH = Path(_real_ap.__file__)

_MODULE_COUNTER = 0


def audit_pack_source() -> str:
    """Return the current text of ``flowwarden/audit_pack.py``."""
    return _AUDIT_PACK_PATH.read_text(encoding="utf-8")


def load_mutated_module(source: str) -> types.ModuleType:
    """Compile *source* as a fresh sibling of ``flowwarden.audit_pack``.

    Registered under a unique synthetic name so repeated calls within
    one process do not collide.  ``__package__`` is set to ``flowwarden``
    so relative imports (``._version``, ``.provenance.signing``) work.
    """
    global _MODULE_COUNTER
    _MODULE_COUNTER += 1
    name = f"flowwarden._mutated_audit_pack_{_MODULE_COUNTER}"

    spec = importlib.util.spec_from_loader(
        name, loader=None, origin=str(_AUDIT_PACK_PATH)
    )
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "flowwarden"
    module.__file__ = str(_AUDIT_PACK_PATH)
    sys.modules[name] = module
    try:
        code = compile(source, str(_AUDIT_PACK_PATH), "exec")
        exec(code, module.__dict__)
    except Exception:
        sys.modules.pop(name, None)
        raise
    return module


# ---------------------------------------------------------------------------
# Tiny fixture helpers (filesystem-based, offline, self-contained)
# ---------------------------------------------------------------------------


def _write_runlog(path: Path, run_id: str) -> None:
    events = [
        {"event": "run_start", "run_id": run_id, "ts": 1000.0},
        {"event": "run_end", "run_id": run_id, "ts": 1001.0},
    ]
    with path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")


def _write_runlog_no_id(path: Path) -> None:
    """A run log with no ``run_start`` event (un-parseable run_id)."""
    path.write_text('{"event": "run_end", "ts": 1001.0}\n', encoding="utf-8")


def _write_attestation(path: Path, run_id: str) -> None:
    body = {
        "schema": "cyclonedx-ai/1.0-flowwarden",
        "run_id": run_id,
        "sig": "",
    }
    path.write_text(json.dumps(body, indent=2), encoding="utf-8")


def _write_policy(path: Path) -> None:
    path.write_text('forbid label(pii) flow_to sink(email);\n', encoding="utf-8")


# ---------------------------------------------------------------------------
# Killer fixture catalogue
# ---------------------------------------------------------------------------


def _all_killers() -> list[Killer]:
    killers: list[Killer] = []

    # ------------------------------------------------------------------
    # 1. verify_empty_chain_returns_true
    # Killer: call verify_audit_pack on a pack built without a key;
    #         it must return False (no chain = unverified).
    # ------------------------------------------------------------------

    def k_verify_unsigned_pack_returns_false(mod: types.ModuleType) -> Any:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            _write_runlog(p / "run.runlog.jsonl", "run-001")
            _write_attestation(p / "run.attestation.json", "run-001")
            out = p / "pack.tar.gz"
            mod.create_audit_pack(str(p), str(out), key=None)
            return mod.verify_audit_pack(str(out))

    killers.append(Killer(
        "verify_unsigned_pack_returns_false",
        k_verify_unsigned_pack_returns_false,
    ))

    # ------------------------------------------------------------------
    # 2. verify_chain_always_true
    # Killer: sign a pack, then tamper with its manifest file content;
    #         verify_audit_pack must return False on the tampered pack.
    # ------------------------------------------------------------------

    def k_verify_tampered_signed_pack_returns_false(mod: types.ModuleType) -> Any:
        import tarfile, io, copy

        # Import real SignerKey from the real package (not mutated).
        from flowwarden.provenance.signing import SignerKey

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            _write_runlog(p / "run.runlog.jsonl", "run-tamper")
            _write_attestation(p / "run.attestation.json", "run-tamper")
            out = p / "pack.tar.gz"
            key = SignerKey.generate()
            mod.create_audit_pack(str(p), str(out), key=key)

            # Read and tamper the manifest (change pack_id) then write a new
            # tarball.
            tampered = p / "tampered.tar.gz"
            with tarfile.open(out, "r:gz") as tf:
                members_data: list[tuple[tarfile.TarInfo, bytes]] = []
                for m in tf.getmembers():
                    fh = tf.extractfile(m)
                    data = fh.read() if fh else b""
                    if m.name == "manifest.json":
                        doc = json.loads(data)
                        doc["manifest"]["pack_id"] = "tampered-id-9999"
                        data = json.dumps(doc).encode("utf-8")
                    members_data.append((m, data))

            with tarfile.open(tampered, "w:gz") as tf:
                for info, data in members_data:
                    info = copy.copy(info)
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))

            return mod.verify_audit_pack(str(tampered))

    killers.append(Killer(
        "verify_tampered_signed_pack_returns_false",
        k_verify_tampered_signed_pack_returns_false,
    ))

    # ------------------------------------------------------------------
    # 3. missing_attestation_check_disabled
    # Killer: run log with no attestation must raise MissingAttestationError.
    # ------------------------------------------------------------------

    def k_missing_attestation_raises(mod: types.ModuleType) -> Any:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            _write_runlog(p / "run.runlog.jsonl", "run-noa")
            out = p / "pack.tar.gz"
            try:
                mod.create_audit_pack(str(p), str(out),
                                      key=None,
                                      allow_missing_attestations=False)
                return "not-raised"
            except Exception as exc:
                if "attestation" in str(exc).lower() or "MissingAttestation" in type(exc).__name__:
                    return "raised"
                return f"wrong-exc:{type(exc).__name__}"

    killers.append(Killer(
        "missing_attestation_raises",
        k_missing_attestation_raises,
    ))

    # ------------------------------------------------------------------
    # 4. sha256_hash_replaced
    # Killer: create a pack and verify that the sha256 in its manifest
    #         matches the actual bytes of the included file.
    # ------------------------------------------------------------------

    def k_sha256_in_manifest_matches_file(mod: types.ModuleType) -> Any:
        import hashlib, tarfile

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            run_path = p / "run.runlog.jsonl"
            _write_runlog(run_path, "run-hash")
            _write_attestation(p / "run.attestation.json", "run-hash")
            out = p / "pack.tar.gz"
            mod.create_audit_pack(str(p), str(out), key=None)

            manifest = mod.open_audit_pack(str(out))["manifest"]
            # Find the runlog entry in contents.
            content_entry = next(
                (c for c in manifest["contents"]
                 if c["archive_path"].startswith("runs/")),
                None,
            )
            if content_entry is None:
                return "no-run-entry"

            # Re-compute the expected hash.
            expected = "sha256:" + hashlib.sha256(run_path.read_bytes()).hexdigest()
            return content_entry["sha256"] == expected

    killers.append(Killer(
        "sha256_in_manifest_matches_file",
        k_sha256_in_manifest_matches_file,
    ))

    # ------------------------------------------------------------------
    # 5. safe_archive_skip_dotdot_check
    # Killer: call _safe_archive_path with a path containing a '..'
    #         component; must raise ValueError.
    # ------------------------------------------------------------------

    def k_dotdot_in_archive_path_raises(mod: types.ModuleType) -> Any:
        base = Path("/tmp/base_mutation_test_log_dir")
        # Construct a path that has '..' in its parts relative to base.
        # relative_to() is lexical; subdir/../evil.txt has parts
        # ('subdir', '..', 'evil.txt') and should be rejected.
        tricky = base / "subdir" / ".." / "evil.txt"
        try:
            mod._safe_archive_path(base, tricky, "runs")
            return "not-raised"
        except ValueError:
            return "raised"
        except Exception as exc:
            # relative_to raises ValueError if tricky is not under base;
            # after '..'-resolution /tmp/evil.txt is outside /tmp/base_… so
            # we may get the outer ValueError first on some Python versions.
            return "raised"

    killers.append(Killer(
        "dotdot_in_archive_path_raises",
        k_dotdot_in_archive_path_raises,
    ))

    # ------------------------------------------------------------------
    # 6. symlink_not_excluded
    # Killer: create a symlink in log_dir; it must NOT appear in the pack.
    # (Skipped gracefully on platforms where symlinks are unsupported.)
    # ------------------------------------------------------------------

    def k_symlink_excluded_from_pack(mod: types.ModuleType) -> Any:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            _write_runlog(p / "run.runlog.jsonl", "run-sym")
            _write_attestation(p / "run.attestation.json", "run-sym")
            # Use a .fw symlink so there is no run_id collision with the
            # existing run log (policy files are classified by extension,
            # not by content, so the symlink would appear as a policy entry
            # in the mutated module where is_symlink() is not checked).
            real_policy = p / "real.fw"
            real_policy.write_text('forbid label(pii) flow_to sink(email);\n',
                                    encoding="utf-8")
            try:
                (p / "symlinked.fw").symlink_to(real_policy)
            except (OSError, NotImplementedError):
                # Platform does not support symlinks — skip this killer.
                return "symlink-unsupported"

            out = p / "pack.tar.gz"
            mod.create_audit_pack(str(p), str(out), key=None)
            manifest = mod.open_audit_pack(str(out))["manifest"]
            archive_paths = {c["archive_path"] for c in manifest["contents"]}
            # Baseline: only "real.fw" appears (symlink excluded).
            # Mutated: both "real.fw" and "symlinked.fw" appear.
            symlink_in_pack = any("symlinked" in ap for ap in archive_paths)
            return "symlink-included" if symlink_in_pack else "symlink-excluded"

    killers.append(Killer(
        "symlink_excluded_from_pack",
        k_symlink_excluded_from_pack,
    ))

    # ------------------------------------------------------------------
    # 7. orphan_detection_inverted
    # Killer: create a pack with one orphan attestation (no matching run
    #         log); orphan_attestation_count must be 1 and run_count 0.
    # ------------------------------------------------------------------

    def k_orphan_attestation_counted(mod: types.ModuleType) -> Any:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            # Only an attestation — no runlog.
            _write_attestation(p / "orphan.attestation.json", "run-orphan")
            out = p / "pack.tar.gz"
            result = mod.create_audit_pack(str(p), str(out), key=None)
            return (result.orphan_attestation_count, result.run_count)

    killers.append(Killer(
        "orphan_attestation_counted",
        k_orphan_attestation_counted,
    ))

    # ------------------------------------------------------------------
    # 8. signing_disabled
    # Killer: create a pack with a key; result.signed must be True and
    #         the manifest must contain a non-empty signature_chain.
    # ------------------------------------------------------------------

    def k_pack_signed_when_key_provided(mod: types.ModuleType) -> Any:
        from flowwarden.provenance.signing import SignerKey
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            _write_runlog(p / "run.runlog.jsonl", "run-sign")
            _write_attestation(p / "run.attestation.json", "run-sign")
            out = p / "pack.tar.gz"
            key = SignerKey.generate()
            result = mod.create_audit_pack(str(p), str(out), key=key)
            manifest_doc = mod.open_audit_pack(str(out))
            chain_len = len(manifest_doc.get("signature_chain", []))
            return (result.signed, chain_len > 0)

    killers.append(Killer(
        "pack_signed_when_key_provided",
        k_pack_signed_when_key_provided,
    ))

    # ------------------------------------------------------------------
    # 9. run_count_includes_anonymous_runs
    # Killer: pack with one identified run + one anonymous run; run_count
    #         must be 1 (anonymous runs without a parseable run_id do not
    #         count toward the identified run total).
    # ------------------------------------------------------------------

    def k_run_count_excludes_anonymous(mod: types.ModuleType) -> Any:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            _write_runlog(p / "run.runlog.jsonl", "run-counted")
            _write_attestation(p / "run.attestation.json", "run-counted")
            _write_runlog_no_id(p / "anon.runlog.jsonl")
            out = p / "pack.tar.gz"
            result = mod.create_audit_pack(
                str(p), str(out), key=None,
                allow_missing_attestations=True,
            )
            return result.run_count

    killers.append(Killer(
        "run_count_excludes_anonymous",
        k_run_count_excludes_anonymous,
    ))

    return killers


def killer_fixtures() -> list[Killer]:
    """Return the standard killer set."""
    return _all_killers()


# ---------------------------------------------------------------------------
# Mutation catalogue
# ---------------------------------------------------------------------------


def audit_pack_mutations() -> list[Mutation]:
    """Curated mutations for the audit-pack module.

    Each entry mutates a security-critical branch. The description
    explains which invariant a surviving mutant would violate.
    """
    return [
        # ----- verify_audit_pack -----
        Mutation(
            name="verify_empty_chain_returns_true",
            needle="if not chain:\n        return False",
            replacement="if not chain:\n        return True",
            description=(
                "An unsigned pack (empty signature chain) must be reported as"
                " unverified (False). Returning True unconditionally for the"
                " empty-chain case accepts packs that were never signed."
            ),
        ),
        Mutation(
            name="verify_chain_always_true",
            needle="return verify_chain(body, chain)",
            replacement="return True",
            description=(
                "``verify_chain`` validates the Ed25519 signature. Replacing"
                " the call with ``return True`` accepts every pack regardless"
                " of whether the signature is valid or the manifest has been"
                " tampered with."
            ),
        ),
        # ----- create_audit_pack: attestation enforcement -----
        Mutation(
            name="missing_attestation_check_disabled",
            needle="if att_path is None and not allow_missing_attestations:",
            replacement="if False and not allow_missing_attestations:",
            description=(
                "Disables the MissingAttestationError guard — run logs with"
                " no matching attestation are silently included even when"
                " allow_missing_attestations=False."
            ),
        ),
        # ----- _FileEntry.compute_hashes -----
        Mutation(
            name="sha256_hash_hardcoded_zeros",
            needle='self.sha256 = "sha256:" + hashlib.sha256(data).hexdigest()',
            replacement='self.sha256 = "sha256:" + "0" * 64',
            description=(
                "Replaces the real SHA-256 digest with 64 zeros. A verifier"
                " that re-computes file hashes to compare against the manifest"
                " would accept arbitrarily modified artefacts."
            ),
        ),
        # ----- _safe_archive_path: path-traversal guard -----
        Mutation(
            name="safe_archive_skip_dotdot_check",
            needle="if any(p == \"..\" for p in parts):",
            replacement="if False:",
            description=(
                "Removes the '..' component check — a path like"
                " ``subdir/../evil.txt`` would be accepted and could overwrite"
                " files outside the extraction directory when the pack is"
                " unpacked."
            ),
        ),
        # ----- _collect_files: symlink exclusion -----
        Mutation(
            name="symlink_not_excluded",
            needle="if not child.is_file() or child.is_symlink():",
            replacement="if not child.is_file():",
            description=(
                "Removes the ``child.is_symlink()`` guard — symbolic links"
                " inside the log directory are included in the pack, which"
                " can inadvertently bundle files outside the intended tree."
            ),
        ),
        # ----- create_audit_pack: orphan detection -----
        Mutation(
            name="orphan_detection_inverted",
            needle=(
                "orphan_att_ids = sorted(set(att_id_to_path) - set(run_id_to_runlog))"
            ),
            replacement=(
                "orphan_att_ids = sorted(set(run_id_to_runlog) - set(att_id_to_path))"
            ),
            description=(
                "Inverts the orphan-detection set subtraction. Attestations"
                " with no matching run log are no longer flagged as orphans;"
                " instead, run_ids that have both a run log and an attestation"
                " are reported as orphans."
            ),
        ),
        # ----- create_audit_pack: signing path -----
        Mutation(
            name="signing_disabled",
            needle=(
                "if key is not None:\n"
                "        entry = sign_chain_entry(manifest_body, [], key)\n"
                "        signature_chain.append(entry)"
            ),
            replacement=(
                "if False:\n"
                "        entry = sign_chain_entry(manifest_body, [], key)\n"
                "        signature_chain.append(entry)"
            ),
            description=(
                "Disables the signing path — packs built with a key are not"
                " signed. ``result.signed`` would always be False and the"
                " manifest ``signature_chain`` would always be empty."
            ),
        ),
        # ----- create_audit_pack: run_count -----
        Mutation(
            name="run_count_includes_anonymous",
            needle='run_count=len([r for r in run_entries if r["run_id"] is not None]),',
            replacement="run_count=len(run_entries),",
            description=(
                "Counts anonymous run logs (no parseable run_id) as identified"
                " runs, inflating run_count beyond the number of attestable"
                " runs in the pack."
            ),
        ),
    ]


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------


def run_mutation_round(
    mutations: Iterable[Mutation] | None = None,
    killers: Iterable[Killer] | None = None,
) -> list[MutationReport]:
    """Apply each mutation, run every killer, return a per-mutation report."""
    mutations = list(mutations) if mutations is not None else audit_pack_mutations()
    killers = list(killers) if killers is not None else killer_fixtures()
    base_source = audit_pack_source()

    # Compute baseline against the *real* module.
    baseline: dict[str, FixtureResult] = {}
    for k in killers:
        try:
            baseline[k.name] = FixtureResult(k.name, k.fn(_real_ap))
        except Exception as exc:  # pragma: no cover — fixture bug
            raise RuntimeError(
                f"Killer fixture {k.name!r} failed against the unmutated module: {exc!r}"
            ) from exc

    reports: list[MutationReport] = []
    for mutation in mutations:
        try:
            patched = apply_mutation(base_source, mutation)
        except MutationApplyError as exc:
            reports.append(MutationReport(mutation, killed=False, apply_error=str(exc)))
            continue

        try:
            mutated_mod = load_mutated_module(patched)
        except Exception as exc:
            # Import-time crash counts as a kill.
            reports.append(MutationReport(
                mutation,
                killed=True,
                killing_outcomes=[FixtureOutcome(
                    name="<module-import>",
                    baseline="<imports>",
                    mutated="<crashed>",
                    error=repr(exc),
                )],
            ))
            continue

        outcomes: list[FixtureOutcome] = []
        for k in killers:
            base_value = baseline[k.name].value
            try:
                mutated_value = k.fn(mutated_mod)
            except Exception as exc:
                outcomes.append(FixtureOutcome(
                    name=k.name,
                    baseline=base_value,
                    mutated=None,
                    error=repr(exc),
                ))
                continue
            outcomes.append(FixtureOutcome(
                name=k.name,
                baseline=base_value,
                mutated=mutated_value,
            ))

        killed = [o for o in outcomes if o.killed]
        surviving = [o for o in outcomes if not o.killed]
        reports.append(MutationReport(
            mutation,
            killed=bool(killed),
            killing_outcomes=killed,
            surviving_outcomes=surviving,
        ))

    return reports


def render_report(reports: list[MutationReport]) -> str:
    from flowwarden._testing.mutation_policy import render_report as _base_render  # noqa: F401
    lines = [r.render() for r in reports]
    survivors = [r for r in reports if not r.killed and r.apply_error is None]
    apply_errors = [r for r in reports if r.apply_error is not None]
    applied = [r for r in reports if r.apply_error is None]
    kill_rate = (sum(1 for r in applied if r.killed) / len(applied)) if applied else 0.0
    summary = (
        f"\naudit_pack mutation summary:"
        f" total={len(reports)}"
        f" applied={len(applied)}"
        f" killed={sum(1 for r in applied if r.killed)}"
        f" survived={len(survivors)}"
        f" apply_errors={len(apply_errors)}"
        f" kill_rate={kill_rate:.0%}"
    )
    return "\n".join(lines) + summary
