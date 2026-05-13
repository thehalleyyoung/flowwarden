"""Runtime enforcement of ``@tool(accepts={...})`` (step #30).

The static analyser already flags flows whose labels exceed a sink's
declared ``accepts``. The runtime mirrors that invariant so that
dynamically-constructed flows (which the static pass cannot see)
still fail closed at the sink. Concretely:

* A label whose name is not in the declared ``accepts`` *and* whose
  level exceeds the maximum declared accept level is rejected with a
  :class:`flowwarden.runtime.FlowViolation` *before* the underlying
  tool body executes.
* Lower-level administrative labels (e.g. ``tenant=acme`` at level
  ``internal``) flow freely into a parameter declared
  ``accepts=external`` because they do not exceed the lattice maximum.
* A policy ``allow`` rule for the flow is the higher authority and
  short-circuits the accepts check; a policy ``redact`` rule strips
  the tainted span and the post-redaction flow is checked against
  ``accepts``.
"""
from __future__ import annotations

import pytest

from flowwarden import tool, install
from flowwarden.labels import Label
from flowwarden.runtime import FlowViolation


PII = Label("pii", level="confidential")
SECRET = Label("secret", level="restricted")
EXTERNAL = Label("external", role="sink")  # level=internal by default
INTERNAL = Label("internal", level="internal")


def test_runtime_rejects_flow_exceeding_accepts() -> None:
    """A confidential label flowing into an internal-max sink raises."""

    @tool(returns=PII, name="lookup_runtime_accepts_1")
    def lookup(x: str) -> str:
        return f"pii:{x}"

    @tool(accepts={"body": "external"}, name="store_runtime_accepts_1")
    def store(body: str) -> str:  # pragma: no cover - never reached
        return body

    with install(""):  # empty policy: only accepts annotation enforces
        rec = lookup("c-1")
        with pytest.raises(FlowViolation) as exc:
            store(body=rec)
    assert "store_runtime_accepts_1" in str(exc.value)
    assert "pii" in str(exc.value)


def test_runtime_rejects_flow_via_positional_arg() -> None:
    """Per-arg attribution works for positional calls, not just kwargs."""

    @tool(returns=SECRET, name="api_key_runtime_accepts")
    def read_key() -> str:
        return "k-secret"

    @tool(accepts={"body": "external"}, name="post_runtime_accepts")
    def post(url: str, body: str) -> None:  # pragma: no cover
        return None

    with install(""):
        key = read_key()
        with pytest.raises(FlowViolation):
            post("http://example", key)


def test_runtime_admits_lower_level_label_through_accepts() -> None:
    """``tenant=acme`` (internal) flows into ``accepts=external`` (internal)."""

    @tool(tenant="acme", name="customer_lookup_runtime_admit")
    def customer_lookup(customer_id: str) -> str:
        return f"acme:{customer_id}"

    @tool(
        tenant="acme",
        accepts={"query": "external"},
        name="vector_search_runtime_admit",
    )
    def vector_search(query: str) -> list[str]:
        return ["doc"]

    with install(""):
        rec = customer_lookup("c-7")
        out = vector_search(query=rec)
    assert out == ["doc"]


def test_runtime_accepts_check_runs_after_redaction() -> None:
    """A REDACT rule strips the tainted span; the post-redaction flow
    is what the accepts annotation is evaluated against, so the call
    proceeds."""

    @tool(returns=PII, name="lookup_runtime_accepts_redact")
    def lookup(x: str) -> str:
        return f"PII({x})"

    @tool(accepts={"body": "external"}, name="store_runtime_accepts_redact")
    def store(body: str) -> str:
        return body

    POLICY = "redact label(pii) flow_to tool(store_runtime_accepts_redact).\n"
    with install(POLICY):
        rec = lookup("c-1")
        out = store(body=rec)
    assert "[REDACTED:pii]" in out


def test_runtime_accepts_check_short_circuited_by_explicit_allow() -> None:
    """An explicit policy ``allow`` rule overrides the accepts annotation."""

    @tool(returns=PII, name="lookup_runtime_accepts_allow")
    def lookup(x: str) -> str:
        return f"pii:{x}"

    @tool(accepts={"body": "external"}, name="store_runtime_accepts_allow")
    def store(body: str) -> str:
        return body

    POLICY = "allow label(pii) flow_to tool(store_runtime_accepts_allow).\n"
    with install(POLICY) as run:
        rec = lookup("c-2")
        out = store(body=rec)
    assert out == rec
    # The decision log should record an annotation-driven FORBID was
    # NOT raised (i.e. only the policy ALLOW fired).
    annotation_forbids = [
        d for d in run.decisions
        if d.get("source") == "annotation" and d.get("decision") == "FORBID"
    ]
    assert annotation_forbids == []


def test_runtime_accepts_violation_recorded_in_runlog() -> None:
    """The annotation-driven violation appears in the run log with
    a ``kind=tool_accepts`` violation entry so auditors can grep it."""

    @tool(returns=SECRET, name="read_secret_runlog_accepts")
    def read_secret() -> str:
        return "s"

    @tool(accepts={"body": "external"}, name="emit_runlog_accepts")
    def emit(body: str) -> None:  # pragma: no cover
        return None

    with install("") as run:
        s = read_secret()
        with pytest.raises(FlowViolation):
            emit(body=s)
    violation_events = [
        e for e in run.runlog.events
        if e.get("event") == "violation" and e.get("kind") == "tool_accepts"
    ]
    assert len(violation_events) == 1
    ev = violation_events[0]
    assert ev["arg"] == "body"
    assert "secret" in ev["labels"]
    assert ev["allowed"] == ["external"]


def test_runtime_unannotated_arg_is_unrestricted() -> None:
    """A parameter with no entry in ``accepts={}`` is unrestricted."""

    @tool(returns=PII, name="lookup_unrestricted")
    def lookup(x: str) -> str:
        return f"pii:{x}"

    @tool(accepts={"meta": "external"}, name="store_unrestricted")
    def store(body: str, meta: str = "") -> str:
        return body

    with install(""):
        rec = lookup("c-1")
        # ``body`` is not listed in accepts, so PII flowing in is fine.
        out = store(body=rec, meta="ok")
    assert out == rec


def test_runtime_does_not_call_tool_body_on_violation() -> None:
    """The underlying tool body must not execute when accepts rejects."""
    calls = []

    @tool(returns=SECRET, name="read_secret_no_call")
    def read_secret() -> str:
        return "k"

    @tool(accepts={"body": "external"}, name="emit_no_call")
    def emit(body: str) -> None:
        calls.append(body)

    with install(""):
        s = read_secret()
        with pytest.raises(FlowViolation):
            emit(body=s)
    assert calls == []
