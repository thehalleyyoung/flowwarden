"""Tests for ``flowwarden doctor``.

Doctor is the first-run / CI sanity command: it should always exit 0
on a healthy editable install, render both text and JSON, and report
on every component listed in 100_STEPS.md step 30 (extras, crypto,
benchmarks, adapters, spec/vector versions).
"""
from __future__ import annotations

import io
import json
from contextlib import redirect_stdout, redirect_stderr

import pytest

from flowwarden.cli import main


def _run(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = main(args)
    return rc, out.getvalue(), err.getvalue()


def test_doctor_human_readable_runs_clean():
    rc, out, _ = _run(["doctor"])
    assert rc == 0, out
    # Headline line and section labels.
    assert "flowwarden" in out
    assert "spec:" in out
    assert "crypto:" in out
    assert "optional extras:" in out
    assert "adapters:" in out
    assert "benchmarks:" in out
    assert "policies:" in out
    assert "overall:" in out
    assert "OK" in out


def test_doctor_json_shape():
    rc, out, _ = _run(["doctor", "--json"])
    assert rc == 0, out
    body = json.loads(out)
    # Top-level keys promised by step 30.
    for key in (
        "flowwarden_version", "python_version", "platform",
        "spec", "vectors", "extras", "crypto", "adapters",
        "benchmarks", "policies", "ok",
    ):
        assert key in body, key
    assert body["ok"] is True
    # Spec section advertises the FW-IFC default + supported list.
    from flowwarden.spec import FW_IFC_SPEC_VERSION, SUPPORTED_SPEC_VERSIONS
    assert body["spec"]["default"] == FW_IFC_SPEC_VERSION
    assert set(body["spec"]["supported"]) == set(SUPPORTED_SPEC_VERSIONS)
    # Crypto section: pure-python Ed25519 must work, HMAC always.
    assert body["crypto"]["pure_python_ed25519"] is True
    assert body["crypto"]["hmac_sha256"] is True
    # All declared adapters must at least import.
    for name in ("openai", "langchain", "crewai", "autogen", "mcp", "llm"):
        assert body["adapters"][name]["importable"] is True
    # Bundled presets must include the OWASP LLM Top 10.
    assert body["policies"]["count"] >= 10
    assert "LLM01" in body["policies"]["names"]
    # Extras section probes every extra group from pyproject.
    for extra in ("bench", "viz", "crypto", "embeddings",
                  "proxy", "docs", "fuzz", "formal", "dev"):
        assert extra in body["extras"]
        assert "installed" in body["extras"][extra]


def test_doctor_help_describes_purpose():
    with pytest.raises(SystemExit) as exc_info:
        _run(["doctor", "--help"])
    assert exc_info.value.code == 0
