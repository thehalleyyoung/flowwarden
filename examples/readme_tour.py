"""Executable mirror of the README's "60-second tour" snippet.

This file exists so the README's headline example is exercised by the
test suite on every commit. If the README's snippet drifts away from the
real public API, the test that runs this script (and the test that
re-executes the README's fenced ``python`` code blocks verbatim) will
fail.

Keep the body of this script in lock-step with the fenced ``python``
block under the "60-second tour" heading in ``README.md``. The only
intentional differences from the README snippet are:

* ``policy.load("./policy.fw")`` is called against a file written into
  a temp directory rather than the repo root, so the example is
  self-contained.
* The ``send_email`` body is ``pass`` instead of ``...`` so a stray
  syntax change in the README (which renders ``...`` as the Ellipsis
  literal) is not silently masked by this file.

Run with::

    python -m examples.readme_tour
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import flowwarden
from flowwarden import tool, Label, runtime, policy, FlowViolation
from flowwarden.tools import clear_registry


def run_tour() -> dict:
    """Execute the README 60-second tour end-to-end.

    Returns a small dict of observable outcomes so tests can assert on
    them without re-parsing stdout.
    """
    # Tool registry is process-global; tests may run this multiple
    # times, so start clean.
    clear_registry()

    PII = Label("pii", level="confidential")
    SECRET = Label("secret", level="restricted")

    @tool(returns=PII, accepts={"customer_id": "internal"})
    def lookup_customer(customer_id: str) -> str:
        return f"Customer {customer_id}: ssn 123-45-6789"

    @tool(returns=SECRET)
    def fetch_api_key(name: str) -> str:
        return "sk-test-deadbeef"

    @tool(accepts={"to": "external", "body": "external"})
    def send_email(to: str, body: str) -> None:
        pass

    # Demonstrate all three policy entry points the README advertises.
    with tempfile.TemporaryDirectory() as td:
        pol_path = Path(td) / "policy.fw"
        pol_path.write_text("forbid label(pii) flow_to tool(send_email).\n")
        pol_from_file = policy.load(str(pol_path))
        assert pol_from_file is not None

    pol_from_preset = policy.preset("HIPAA:minimum_necessary")
    assert pol_from_preset is not None

    pol = policy.parse_policy(
        "forbid label(pii) flow_to tool(send_email).\n"
    )

    blocked = False
    violation_text = ""
    with runtime.guard(policy=pol) as agent:
        record = lookup_customer("c-118")
        rewritten = agent.llm_call(
            f"Draft an email body using: {record}"
        )
        try:
            send_email(to="ops@vendor.com", body=rewritten)
        except FlowViolation as exc:
            blocked = True
            violation_text = str(exc)

        att = agent.attestation_for(rewritten)
        signed = flowwarden.sign_attestation(att, secret=b"shared-hmac-key")
        verified = flowwarden.verify_attestation(
            signed, secret=b"shared-hmac-key"
        )
        # Negative control: a wrong key must NOT verify.
        tampered_ok = flowwarden.verify_attestation(
            signed, secret=b"wrong-hmac-key"
        )

    return {
        "record": record,
        "rewritten": rewritten,
        "blocked": blocked,
        "violation_text": violation_text,
        "attestation_type": type(att).__name__,
        "verified": verified,
        "wrong_key_verified": tampered_ok,
    }


def main() -> int:
    out = run_tour()
    if not out["blocked"]:
        print("ERROR: the PII->send_email flow was NOT blocked")
        return 1
    if not out["verified"]:
        print("ERROR: signed attestation did not verify with the right key")
        return 1
    if out["wrong_key_verified"]:
        print("ERROR: signed attestation verified with the WRONG key")
        return 1
    print("blocked:", out["violation_text"].splitlines()[0])
    print("attestation:", out["attestation_type"], "verified=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
