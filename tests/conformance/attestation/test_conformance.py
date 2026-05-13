"""Flowwarden attestation conformance tests.

These tests are intentionally *self-contained*: they do not import
anything from the ``flowwarden`` package.  Third-party verifiers
(regulators, customers, auditors) can copy ``verifier.py`` and this
file to an isolated environment and run::

    pytest test_conformance.py

without installing *flowwarden* at all.

Fixture index
-------------
Valid attestations (all checks must pass):
  valid_minimal.json              — minimal required fields, no signature
  valid_with_ed25519.json         — single Ed25519 chain entry
  valid_two_signers.json          — two-entry Ed25519 chain

Invalid attestations (at least one check must fail):
  invalid_missing_fields.json     — required fields absent
  invalid_hash_format.json        — hash values in wrong format
  invalid_ed25519_tampered.json   — chain sig has one flipped byte
  invalid_bad_label_inheritance.json  — label_inheritance entry missing output_bytes
  invalid_bad_chain_prev.json     — chain entry has wrong prev pointer
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import pathlib

# ---- locate verifier.py relative to this file (no flowwarden import) -------
_HERE = pathlib.Path(__file__).parent
_FIXTURES = _HERE / "fixtures"

# Import verifier.py as a module without relying on it being on sys.path.
# We register it in sys.modules so that @dataclass (which looks up cls.__module__)
# can resolve the namespace correctly.
_MODULE_NAME = "_fw_conformance_verifier"
_spec = importlib.util.spec_from_file_location(_MODULE_NAME, _HERE / "verifier.py")
assert _spec is not None
_verifier = importlib.util.module_from_spec(_spec)
sys.modules[_MODULE_NAME] = _verifier
assert _spec.loader is not None
_spec.loader.exec_module(_verifier)  # type: ignore[union-attr]

verify_attestation = _verifier.verify_attestation
verify_attestation_file = _verifier.verify_attestation_file
VerificationResult = _verifier.VerificationResult
verify_hmac_sig = _verifier.verify_hmac_sig

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load(name: str) -> dict:
    with open(_FIXTURES / name, encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
# § 1 — valid attestations: all pass
# ---------------------------------------------------------------------------

class TestValidAttestations:
    """Every fixture in this class must produce VerificationResult.ok == True."""

    def test_valid_minimal(self) -> None:
        result = verify_attestation(_load("valid_minimal.json"))
        assert result.ok, result.errors

    def test_valid_minimal_has_no_errors(self) -> None:
        result = verify_attestation(_load("valid_minimal.json"))
        assert result.errors == []

    def test_valid_minimal_warns_unsigned(self) -> None:
        """A minimal attestation with no sig should emit an advisory warning."""
        result = verify_attestation(_load("valid_minimal.json"))
        assert result.ok
        assert any("authenticity" in w for w in result.warnings), result.warnings

    def test_valid_with_ed25519(self) -> None:
        result = verify_attestation(_load("valid_with_ed25519.json"))
        assert result.ok, result.errors

    def test_valid_with_ed25519_no_errors(self) -> None:
        result = verify_attestation(_load("valid_with_ed25519.json"))
        assert result.errors == []

    def test_valid_with_ed25519_no_warnings(self) -> None:
        """A signed attestation should not warn about missing sig."""
        result = verify_attestation(_load("valid_with_ed25519.json"))
        assert not any("authenticity" in w for w in result.warnings)

    def test_valid_two_signers(self) -> None:
        result = verify_attestation(_load("valid_two_signers.json"))
        assert result.ok, result.errors

    def test_valid_two_signers_no_errors(self) -> None:
        result = verify_attestation(_load("valid_two_signers.json"))
        assert result.errors == []

    def test_valid_file_path(self) -> None:
        """verify_attestation_file() works on an actual file path."""
        result = verify_attestation_file(_FIXTURES / "valid_minimal.json")
        assert result.ok, result.errors


# ---------------------------------------------------------------------------
# § 2 — invalid attestations: at least one error must appear
# ---------------------------------------------------------------------------

class TestInvalidAttestations:
    """Every fixture in this class must produce VerificationResult.ok == False."""

    def test_invalid_missing_fields(self) -> None:
        result = verify_attestation(_load("invalid_missing_fields.json"))
        assert not result.ok
        assert result.errors

    def test_invalid_missing_fields_names(self) -> None:
        result = verify_attestation(_load("invalid_missing_fields.json"))
        # Each missing required field should appear in the error messages
        error_text = " ".join(result.errors)
        for missing in ("response_hash", "provenance_graph_hash", "signer"):
            assert missing in error_text, f"Expected error for '{missing}', got: {result.errors}"

    def test_invalid_hash_format(self) -> None:
        result = verify_attestation(_load("invalid_hash_format.json"))
        assert not result.ok

    def test_invalid_hash_format_mentions_field(self) -> None:
        result = verify_attestation(_load("invalid_hash_format.json"))
        error_text = " ".join(result.errors)
        assert "response_hash" in error_text or "provenance_graph_hash" in error_text

    def test_invalid_ed25519_tampered(self) -> None:
        result = verify_attestation(_load("invalid_ed25519_tampered.json"))
        assert not result.ok

    def test_invalid_ed25519_tampered_mentions_chain(self) -> None:
        result = verify_attestation(_load("invalid_ed25519_tampered.json"))
        error_text = " ".join(result.errors)
        assert "signature_chain" in error_text or "Ed25519" in error_text

    def test_invalid_bad_label_inheritance(self) -> None:
        result = verify_attestation(_load("invalid_bad_label_inheritance.json"))
        assert not result.ok

    def test_invalid_bad_label_inheritance_mentions_field(self) -> None:
        result = verify_attestation(_load("invalid_bad_label_inheritance.json"))
        error_text = " ".join(result.errors)
        assert "output_bytes" in error_text or "label_inheritance" in error_text

    def test_invalid_bad_chain_prev(self) -> None:
        result = verify_attestation(_load("invalid_bad_chain_prev.json"))
        assert not result.ok

    def test_invalid_bad_chain_prev_mentions_prev(self) -> None:
        result = verify_attestation(_load("invalid_bad_chain_prev.json"))
        error_text = " ".join(result.errors)
        assert "prev" in error_text or "signature_chain" in error_text


# ---------------------------------------------------------------------------
# § 3 — structural / unit tests for the verifier itself
# ---------------------------------------------------------------------------

class TestVerifierUnit:
    """Direct unit tests for verifier helper functions."""

    def _base_bundle(self) -> dict:
        return {
            "schema": "cyclonedx-ai/1.0-flowwarden",
            "run_id": "unit-test-001",
            "response_hash": "sha256:" + "a" * 64,
            "provenance_graph_hash": "sha256:" + "b" * 64,
            "signer": "did:key:flowwarden-test",
        }

    def test_empty_dict_fails(self) -> None:
        result = verify_attestation({})
        assert not result.ok
        assert result.errors

    def test_non_dict_input_is_handled(self) -> None:
        # verify_attestation_file on a malformed JSON file
        import tempfile, os
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as tmp:
            tmp.write('"not an object"')
            tmp_path = tmp.name
        try:
            result = verify_attestation_file(tmp_path)
            assert not result.ok
        finally:
            os.unlink(tmp_path)

    def test_missing_run_id(self) -> None:
        b = self._base_bundle()
        del b["run_id"]
        result = verify_attestation(b)
        assert not result.ok
        assert any("run_id" in e for e in result.errors)

    def test_empty_signer_field(self) -> None:
        b = self._base_bundle()
        b["signer"] = ""
        result = verify_attestation(b)
        assert not result.ok

    def test_wrong_response_hash_prefix(self) -> None:
        b = self._base_bundle()
        b["response_hash"] = "md5:" + "a" * 32
        result = verify_attestation(b)
        assert not result.ok

    def test_label_inheritance_not_array(self) -> None:
        b = self._base_bundle()
        b["label_inheritance"] = "not-an-array"
        result = verify_attestation(b)
        assert not result.ok

    def test_label_inheritance_entry_bad_output_bytes(self) -> None:
        b = self._base_bundle()
        b["label_inheritance"] = [{"output_bytes": [0], "labels": ["pii"]}]
        result = verify_attestation(b)
        assert not result.ok

    def test_label_inheritance_entry_negative_bytes(self) -> None:
        b = self._base_bundle()
        b["label_inheritance"] = [{"output_bytes": [-1, 10], "labels": ["pii"]}]
        result = verify_attestation(b)
        assert not result.ok

    def test_policy_decisions_bad_decision_value(self) -> None:
        b = self._base_bundle()
        b["policy_decisions"] = [{"rule": "r", "fired": False, "decision": "UNKNOWN_DECISION"}]
        result = verify_attestation(b)
        assert not result.ok

    def test_policy_decisions_valid_decision_values(self) -> None:
        b = self._base_bundle()
        for decision in ("ALLOW", "FORBID", "WARN"):
            b["policy_decisions"] = [{"rule": "r", "fired": False, "decision": decision}]
            result = verify_attestation(b)
            assert result.ok, f"decision={decision!r} should be valid: {result.errors}"

    def test_empty_signature_chain_gives_warning(self) -> None:
        b = self._base_bundle()
        b["signature_chain"] = []
        b["sig"] = ""
        result = verify_attestation(b)
        assert result.ok, result.errors
        assert any("authenticity" in w for w in result.warnings)

    def test_non_existent_file(self) -> None:
        result = verify_attestation_file("/nonexistent/path/attestation.json")
        assert not result.ok
        assert result.errors

    def test_hmac_verification_correct(self) -> None:
        """verify_hmac_sig returns True for a correctly computed HMAC."""
        import hashlib, hmac as _hmac_mod, json as _json

        bundle = self._base_bundle()
        secret = b"test-secret"

        def canonical(obj: dict) -> bytes:
            return _json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

        body = {
            "schema": bundle["schema"],
            "run_id": bundle["run_id"],
            "response_hash": bundle["response_hash"],
            "provenance_graph_hash": bundle["provenance_graph_hash"],
            "label_inheritance": [],
            "policy_version": "",
            "policy_decisions": [],
            "signer": bundle["signer"],
        }
        mac = _hmac_mod.new(secret, canonical(body), hashlib.sha256).hexdigest()
        bundle["sig"] = f"hmac-sha256:{mac}"
        assert verify_hmac_sig(bundle, secret)

    def test_hmac_verification_wrong_secret(self) -> None:
        bundle = self._base_bundle()
        bundle["sig"] = "hmac-sha256:" + "a" * 64
        assert not verify_hmac_sig(bundle, b"wrong-secret")

    def test_hmac_verification_bad_prefix(self) -> None:
        bundle = self._base_bundle()
        bundle["sig"] = "sha256:" + "a" * 64
        assert not verify_hmac_sig(bundle, b"any-secret")


# ---------------------------------------------------------------------------
# § 4 — fixture completeness meta-tests
# ---------------------------------------------------------------------------

class TestFixtureCompleteness:
    """Ensure all expected fixture files exist and parse as valid JSON."""

    EXPECTED = [
        "valid_minimal.json",
        "valid_with_ed25519.json",
        "valid_two_signers.json",
        "invalid_missing_fields.json",
        "invalid_hash_format.json",
        "invalid_ed25519_tampered.json",
        "invalid_bad_label_inheritance.json",
        "invalid_bad_chain_prev.json",
    ]

    def test_all_fixtures_exist(self) -> None:
        for name in self.EXPECTED:
            path = _FIXTURES / name
            assert path.exists(), f"Missing fixture: {name}"

    def test_all_fixtures_valid_json(self) -> None:
        for name in self.EXPECTED:
            path = _FIXTURES / name
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            assert isinstance(data, dict), f"{name} root must be a JSON object"

    def test_valid_fixtures_pass(self) -> None:
        for name in self.EXPECTED:
            if not name.startswith("valid_"):
                continue
            result = verify_attestation(_load(name))
            assert result.ok, f"{name} should pass but got errors: {result.errors}"

    def test_invalid_fixtures_fail(self) -> None:
        for name in self.EXPECTED:
            if not name.startswith("invalid_"):
                continue
            result = verify_attestation(_load(name))
            assert not result.ok, f"{name} should fail but passed"


# ---------------------------------------------------------------------------
# Run as a script (no pytest required)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import traceback

    all_cases = [
        TestValidAttestations,
        TestInvalidAttestations,
        TestVerifierUnit,
        TestFixtureCompleteness,
    ]
    passed = failed = 0
    for cls in all_cases:
        inst = cls()
        for name in dir(inst):
            if not name.startswith("test_"):
                continue
            method = getattr(inst, name)
            try:
                method()
                print(f"  PASS  {cls.__name__}.{name}")
                passed += 1
            except Exception:
                print(f"  FAIL  {cls.__name__}.{name}")
                traceback.print_exc()
                failed += 1
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
