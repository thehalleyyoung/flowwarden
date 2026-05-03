"""Runtime redaction — REDACT decisions actually scrub tainted bytes.

The policy DSL has parsed ``redact`` since v1, but the runtime
previously only honoured FORBID and ALLOW. These tests pin the
behaviour the README §3 documents:

  > At every sink, flowwarden either raises FlowViolation or
  > returns a redacted output, depending on policy.

That covers both the tool-arg sink and the LLM-prompt sink.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from flowwarden import (
    Label,
    FlowViolation,
    install,
    parse_policy,
    tool,
    redact_value,
    LabelSet,
)
from flowwarden.runtime import _redaction_sentinel
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")
SECRET = Label("secret", level="secret")


@pytest.fixture(autouse=True)
def _isolate_registry():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def test_redact_value_replaces_string_substrings():
    tainted = {"jane doe": LabelSet({PII}), "ssn 123-45-6789": LabelSet({PII})}
    body = "Customer is jane doe with ssn 123-45-6789, urgent."
    out, recs = redact_value(body, tainted)
    assert "jane doe" not in out
    assert "123-45-6789" not in out
    assert "[REDACTED:pii]" in out
    assert sum(r["bytes_removed"] for r in recs) == len("jane doe") + len("ssn 123-45-6789")


def test_redact_value_recurses_into_dict_and_list():
    tainted = {"sk-hunter2": LabelSet({SECRET})}
    payload = {"headers": {"auth": "Bearer sk-hunter2"}, "body": ["sk-hunter2", "ok"]}
    out, recs = redact_value(payload, tainted)
    assert "sk-hunter2" not in json.dumps(out)
    assert out["headers"]["auth"] == "Bearer [REDACTED:secret]"
    assert out["body"] == ["[REDACTED:secret]", "ok"]
    assert sum(r["occurrences"] for r in recs) == 2


def test_redaction_sentinel_includes_all_label_names():
    s = _redaction_sentinel(LabelSet({Label("pii"), Label("phi")}))
    assert s == "[REDACTED:phi,pii]"


# ---------------------------------------------------------------------------
# Runtime: REDACT at a tool sink
# ---------------------------------------------------------------------------


_REDACT_POLICY = """
redact label(pii) flow_to tool(send_email).
forbid label(secret) flow_to tool(send_email).
"""


def _build_redact_pipeline():
    @tool(returns=PII)
    def lookup(_x: str) -> str:
        return "Jane Doe ssn 123-45-6789"

    @tool(accepts={"body": "external"})
    def send_email(body: str) -> str:
        return f"sent:{body}"

    return lookup, send_email


def test_redact_replaces_pii_in_kwarg_at_tool_sink():
    lookup, send_email = _build_redact_pipeline()
    with install(_REDACT_POLICY) as run:
        record = lookup("c-1")
        out = send_email(body=f"Please refund {record} now.")
    assert "Jane Doe" not in out
    assert "[REDACTED:pii]" in out
    sink_node = next(n for n in run.graph.nodes if n.name == "send_email")
    assert sink_node.policy_decision == "REDACT"
    assert run.redactions, "expected at least one redaction record"
    rec = run.redactions[0]
    assert rec["sink_kind"] == "tool" and rec["sink_name"] == "send_email"
    assert rec["bytes_removed"] >= len("Jane Doe ssn 123-45-6789")
    assert any("redact" in r["rule"].lower() for r in run.decisions)


def test_redact_does_not_block_call_unlike_forbid():
    """Sanity: redact returns a value, doesn't raise."""
    lookup, send_email = _build_redact_pipeline()
    with install(_REDACT_POLICY) as run:
        rec = lookup("c-2")
        # Must not raise.
        out = send_email(body=rec)
    assert out.startswith("sent:")
    assert "[REDACTED:pii]" in out


def test_forbid_still_wins_over_redact():
    pol = """
    forbid label(pii) flow_to tool(send_email).
    redact label(pii) flow_to tool(send_email).
    """
    lookup, send_email = _build_redact_pipeline()
    with install(pol) as run:
        rec = lookup("c-3")
        with pytest.raises(FlowViolation):
            send_email(body=rec)


# ---------------------------------------------------------------------------
# Runtime: REDACT at the LLM sink
# ---------------------------------------------------------------------------


def test_redact_strips_pii_from_llm_prompt_before_rewrite():
    pol = "redact label(pii) flow_to llm_call(*).\n"

    @tool(returns=PII)
    def lookup(_x: str) -> str:
        return "Bob secret-acct-99"

    seen = {}

    def _capture(text: str) -> str:
        seen["prompt"] = text
        return text

    with install(pol) as run:
        rec = lookup("c-9")
        prompt = f"Summarise: {rec}"
        out = run.llm_call(prompt, model="m1", rewrite=_capture)
    assert "Bob secret-acct-99" not in seen["prompt"], seen["prompt"]
    assert "[REDACTED:pii]" in seen["prompt"]
    assert "[REDACTED:pii]" in out
    assert run.redactions and run.redactions[0]["sink_kind"] == "llm"
    assert run.redactions[0]["sink_name"] == "m1"


def test_forbid_secret_to_llm_raises_via_runtime():
    """Bonus: now that llm_call evaluates flow rules, forbid fires too.

    This covers the README §5 example
    ``forbid label(secret) flow_to llm_call(*)`` end-to-end.
    """
    pol = "forbid label(secret) flow_to llm_call(*).\n"

    @tool(returns=SECRET)
    def read_key(_n: str) -> str:
        return "sk-xyz"

    with install(pol) as run:
        key = read_key("api")
        with pytest.raises(FlowViolation):
            run.llm_call(f"use this: {key}", model="m1")


# ---------------------------------------------------------------------------
# Runlog persistence + CLI
# ---------------------------------------------------------------------------


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_redaction_event_persists_in_runlog(tmp_path):
    lookup, send_email = _build_redact_pipeline()
    out_path = tmp_path / "run.jsonl"
    with install(_REDACT_POLICY) as run:
        rec = lookup("c-1")
        send_email(body=f"refund: {rec}")
        run.write_runlog(out_path, response_text="ok")
    events = [json.loads(l) for l in out_path.read_text().splitlines() if l.strip()]
    redactions = [e for e in events if e["event"] == "redaction"]
    assert redactions, events
    assert redactions[0]["sink_name"] == "send_email"
    assert redactions[0]["bytes_removed"] > 0


def test_cli_redactions_subcommand_lists_events(tmp_path):
    lookup, send_email = _build_redact_pipeline()
    out_path = tmp_path / "run.jsonl"
    with install(_REDACT_POLICY) as run:
        rec = lookup("c-1")
        send_email(body=f"refund: {rec}")
        run.write_runlog(out_path, response_text="ok")
    cli = subprocess.run(
        [sys.executable, "-m", "flowwarden", "redactions", str(out_path), "--json"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert cli.returncode == 0, cli.stderr
    data = json.loads(cli.stdout)
    assert data["redactions"]
    assert data["redactions"][0]["sink_name"] == "send_email"

    # --fail-if-any flips the exit code.
    cli2 = subprocess.run(
        [sys.executable, "-m", "flowwarden", "redactions",
         str(out_path), "--fail-if-any"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert cli2.returncode == 1
    assert "send_email" in cli2.stdout


def test_cli_redactions_clean_run_exit_zero(tmp_path):
    """A run with no redactions returns exit 0 even with --fail-if-any."""
    @tool(returns=PII)
    def lookup(_x: str) -> str:
        return "no-pii-here"

    @tool(accepts={"body": "external"})
    def store(body: str) -> str:
        return body

    out_path = tmp_path / "run.jsonl"
    with install("allow label(pii) flow_to tool(store).\n") as run:
        rec = lookup("c-1")
        store(body=rec)
        run.write_runlog(out_path, response_text="ok")
    cli = subprocess.run(
        [sys.executable, "-m", "flowwarden", "redactions",
         str(out_path), "--fail-if-any"],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert cli.returncode == 0, cli.stdout + cli.stderr


# ---------------------------------------------------------------------------
# End-to-end: real fixture policy + multi-step pipeline
# ---------------------------------------------------------------------------


def test_e2e_redaction_pipeline_through_summariser_then_email(tmp_path):
    """A realistic chain: lookup -> summariser -> send_email.

    Policy: PII may flow into summariser as-is, but must be redacted
    before send_email. The final email body must contain no PII bytes.
    """
    pol_text = """
    allow label(pii) flow_to tool(summariser).
    redact label(pii) flow_to tool(send_email).
    """

    @tool(returns=PII)
    def lookup(_id: str) -> str:
        return "Customer 42: Jane Doe, ssn 123-45-6789, card 4111-1111-1111-1234"

    @tool(returns=PII)
    def summariser(text: str) -> str:
        return f"summary: {text[:80]}"

    @tool(accepts={"body": "external"})
    def send_email(body: str) -> str:
        return body

    with install(pol_text) as run:
        rec = lookup("c-42")
        summary = summariser(rec)
        sent = send_email(body=f"Dear ops, please review: {summary}")
        out_path = tmp_path / "run.jsonl"
        run.write_runlog(out_path, response_text=sent)

    # No raw PII bytes survive into the bytes the sink saw.
    assert "Jane Doe" not in sent
    assert "123-45-6789" not in sent
    assert "[REDACTED:pii]" in sent

    # Provenance graph reflects the REDACT decision on the email node.
    email_node = next(n for n in run.graph.nodes if n.name == "send_email")
    assert email_node.policy_decision == "REDACT"

    # CLI reports it.
    cli = subprocess.run(
        [sys.executable, "-m", "flowwarden", "redactions",
         str(out_path)],
        capture_output=True, text=True, cwd=REPO_ROOT,
    )
    assert cli.returncode == 0, cli.stderr
    assert "send_email" in cli.stdout
    assert "pii" in cli.stdout
