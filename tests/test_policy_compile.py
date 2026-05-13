"""Tests for ``flowwarden.policy.compile`` (roadmap step #25) and the
public exception hierarchy in :mod:`flowwarden.errors` (roadmap step
#26)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import flowwarden
from flowwarden import policy as policy_mod
from flowwarden.canonical import policy_to_canonical_json, policy_digest
from flowwarden.errors import (
    AttestationVerificationError,
    ConformanceMismatchError,
    FlowwardenError,
    MarkerVerificationError,
    PolicyDeniedError,
    PolicyError,
    PolicyParseError,
)


SRC = """
forbid label(pii) flow_to sink(*).
allow label(public) flow_to sink(*).
"""


def test_compile_target_policy_returns_policy():
    pol = policy_mod.compile(SRC, target="policy")
    assert isinstance(pol, policy_mod.Policy)
    assert len(pol.rules) == 2


def test_compile_target_ir_dict_has_spec_stamps():
    ir = policy_mod.compile(SRC, target="ir")
    assert isinstance(ir, dict)
    assert ir["spec_kind"] == "fw-ifc/policy-ir"
    assert "spec_version" in ir
    assert "rules" in ir


def test_compile_target_json_is_pretty_and_parses():
    s = policy_mod.compile(SRC, target="json")
    assert isinstance(s, str)
    assert "\n" in s  # pretty-printed
    assert json.loads(s)["spec_kind"] == "fw-ifc/policy-ir"


def test_compile_target_json_compact():
    s = policy_mod.compile(SRC, target="json", indent=None)
    assert isinstance(s, str)
    assert "\n" not in s


def test_compile_canonical_json_matches_helper():
    s = policy_mod.compile(SRC, target="canonical-json")
    pol = policy_mod.compile(SRC, target="policy")
    assert s == policy_to_canonical_json(pol)


def test_compile_canonical_json_is_byte_stable():
    a = policy_mod.compile(SRC, target="canonical-json")
    b = policy_mod.compile(SRC, target="canonical-json")
    assert a == b


def test_compile_digest_matches_helper():
    d = policy_mod.compile(SRC, target="digest")
    pol = policy_mod.compile(SRC, target="policy")
    assert d == policy_digest(pol)
    assert len(d) == 64  # hex sha256


def test_compile_unknown_target_raises_value_error():
    with pytest.raises(ValueError, match="unknown compile target"):
        policy_mod.compile(SRC, target="yaml")


def test_compile_parse_error_raises_policy_parse_error():
    with pytest.raises(PolicyParseError):
        policy_mod.compile("forbid this is not valid syntax @@@", target="json")


def test_policy_parse_error_is_also_syntax_error():
    # Backwards compatibility: catching SyntaxError must still work.
    with pytest.raises(SyntaxError):
        policy_mod.compile("@@@@", target="json")


def test_parse_policy_legacy_raises_subclass():
    """``parse_policy`` continues to raise PolicySyntaxError, which is now a
    subclass of the public PolicyParseError."""
    from flowwarden.policy import PolicySyntaxError

    with pytest.raises(PolicyParseError):
        policy_mod.parse_policy("@@@")
    # Subclass relationship is preserved
    assert issubclass(PolicySyntaxError, PolicyParseError)
    assert issubclass(PolicySyntaxError, SyntaxError)


def test_module_reexports_compile():
    """``flowwarden.policy.compile`` must be reachable from a top-level
    import (the README-quoted stable form)."""
    assert flowwarden.policy.compile is policy_mod.compile


def test_error_hierarchy():
    assert issubclass(PolicyError, FlowwardenError)
    assert issubclass(PolicyParseError, PolicyError)
    assert issubclass(PolicyDeniedError, PolicyError)
    assert issubclass(MarkerVerificationError, FlowwardenError)
    assert issubclass(AttestationVerificationError, FlowwardenError)
    assert issubclass(ConformanceMismatchError, FlowwardenError)


def test_policy_denied_error_carries_context():
    err = PolicyDeniedError(
        "denied",
        rule="r1",
        labels="pii",
        sink_kind="tool",
        sink_name="email",
    )
    assert err.rule == "r1"
    assert err.sink_kind == "tool"
    assert err.sink_name == "email"


def test_marker_verification_error_reason_default_and_explicit():
    assert MarkerVerificationError("x").reason == "bad_mac"
    assert MarkerVerificationError("y", reason="missing_key").reason == "missing_key"


def test_conformance_mismatch_carries_vector_id():
    err = ConformanceMismatchError("v", vector_id="L1", expected=1, actual=2)
    assert err.vector_id == "L1"
    assert err.expected == 1 and err.actual == 2


def test_errors_in_stable_api_set():
    for name in (
        "FlowwardenError",
        "PolicyError",
        "PolicyParseError",
        "PolicyDeniedError",
        "MarkerVerificationError",
        "AttestationVerificationError",
        "ConformanceMismatchError",
    ):
        assert name in flowwarden.STABLE_API
        assert hasattr(flowwarden, name)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "flowwarden", *args],
        capture_output=True,
        text=True,
        cwd=str(cwd) if cwd else None,
    )


def test_cli_policy_compile_json(tmp_path: Path):
    p = tmp_path / "policy.fw"
    p.write_text(SRC, encoding="utf-8")
    res = _run_cli("policy", "compile", str(p))
    assert res.returncode == 0, res.stderr
    body = json.loads(res.stdout)
    assert body["spec_kind"] == "fw-ifc/policy-ir"


def test_cli_policy_compile_digest(tmp_path: Path):
    p = tmp_path / "policy.fw"
    p.write_text(SRC, encoding="utf-8")
    res = _run_cli("policy", "compile", str(p), "--target", "digest")
    assert res.returncode == 0, res.stderr
    digest = res.stdout.strip()
    assert len(digest) == 64
    assert digest == policy_digest(policy_mod.parse_policy(SRC))


def test_cli_policy_compile_canonical_json_byte_stable(tmp_path: Path):
    p = tmp_path / "policy.fw"
    p.write_text(SRC, encoding="utf-8")
    res1 = _run_cli("policy", "compile", str(p), "--target", "canonical-json")
    res2 = _run_cli("policy", "compile", str(p), "--target", "canonical-json")
    assert res1.returncode == 0 and res2.returncode == 0
    assert res1.stdout == res2.stdout


def test_cli_policy_compile_parse_error_exit_1(tmp_path: Path):
    p = tmp_path / "bad.fw"
    p.write_text("@@@ not valid", encoding="utf-8")
    res = _run_cli("policy", "compile", str(p))
    assert res.returncode == 1
    assert "ERROR" in res.stderr


def test_cli_policy_compile_missing_file_exit_2(tmp_path: Path):
    res = _run_cli("policy", "compile", str(tmp_path / "nope.fw"))
    assert res.returncode == 2


# ---------------------------------------------------------------------------
# FWC binary decision-tree format (step #204)
# ---------------------------------------------------------------------------


def test_compile_target_fwc_returns_bytes():
    result = policy_mod.compile(SRC, target="fwc")
    assert isinstance(result, bytes)


def test_compile_to_fwc_magic_header():
    from flowwarden.policy import compile_to_fwc
    result = compile_to_fwc(SRC)
    import json as _json
    envelope = _json.loads(result)
    assert envelope.get("magic") == "FWC/1"


def test_compile_to_fwc_has_digest():
    from flowwarden.policy import compile_to_fwc
    result = compile_to_fwc(SRC)
    import json as _json
    envelope = _json.loads(result)
    assert "digest" in envelope
    assert len(envelope["digest"]) > 0


def test_load_fwc_returns_policy():
    from flowwarden.policy import compile_to_fwc, load_fwc, Policy
    fwc = compile_to_fwc(SRC)
    policy = load_fwc(fwc)
    assert isinstance(policy, Policy)


def test_fwc_roundtrip_identical_canonical_ir():
    from flowwarden.policy import compile_to_fwc, load_fwc
    from flowwarden.canonical import canonical_policy, policy_digest
    source_policy = policy_mod.compile(SRC, target="policy")
    fwc = compile_to_fwc(SRC)
    fwc_policy = load_fwc(fwc)
    assert canonical_policy(fwc_policy) == canonical_policy(source_policy)


def test_fwc_roundtrip_identical_digest():
    from flowwarden.policy import compile_to_fwc, load_fwc
    from flowwarden.canonical import policy_digest
    source_policy = policy_mod.compile(SRC, target="policy")
    fwc = compile_to_fwc(SRC)
    fwc_policy = load_fwc(fwc)
    assert policy_digest(fwc_policy) == policy_digest(source_policy)


def test_load_fwc_rejects_wrong_magic():
    from flowwarden.policy import load_fwc
    import json as _json
    bad = _json.dumps({"magic": "NOTFWC", "source": SRC}).encode()
    with pytest.raises(ValueError, match="FWC"):
        load_fwc(bad)


def test_cli_compile_fwc_writes_file(tmp_path: Path):
    import json as _json
    from flowwarden.cli import main as fw_main
    fw_file = tmp_path / "policy.fw"
    fw_file.write_text(SRC, encoding="utf-8")
    fwc_file = tmp_path / "policy.fwc"
    rc = fw_main(["policy", "compile", str(fw_file), "--target", "fwc", "--output", str(fwc_file)])
    assert rc == 0
    assert fwc_file.exists()
    envelope = _json.loads(fwc_file.read_bytes())
    assert envelope.get("magic") == "FWC/1"
