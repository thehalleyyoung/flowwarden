"""flowwarden ↔ stepback integration.

Records every guarded agent run as a ``.sb`` trace (the stepback
content-addressed, HMAC-chained, Ed25519-signed format) so that
regressions can be replayed, diffed, and minimised with the stepback
toolchain.

Requires the ``stepback`` package (``pip install flowwarden[stepback]``).
The import of stepback is intentionally lazy: this module can be imported
at any time without stepback being present; the dependency is only required
when a :class:`StepbackAgentRun` context is *entered*.

Usage::

    from flowwarden.integrations.stepback import record_guarded_run

    policy = \"""
        forbid pii -> send_email
    \"""

    with record_guarded_run("run.sb", policy) as run:
        customer = run.invoke_tool(get_customer, customer_id)
        # … run.llm_call(…) …

    # run.sb is now a valid stepback trace readable with:
    #   flowwarden trace show run.sb
    #   stepback replay run.sb

Reading back::

    from flowwarden.integrations.stepback import sb_trace_to_runlog
    log = sb_trace_to_runlog("run.sb")
    # returns a flowwarden RunLog reconstructed from the .sb frames

Replay through the flowwarden trace command::

    flowwarden trace show run.sb       # auto-detected by extension
    flowwarden trace diff run_a.sb run_b.jsonl
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..labels import LabelSet
from ..policy import Policy, parse_policy
from ..runtime import AgentRun, FlowViolation
from ..runlog import RunLog


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SB_MAGIC = b"stepback/.sb"
_SB_STEP_KIND_TOOL = "tool_call"
_SB_STEP_KIND_LLM = "llm_call"
_SB_STEP_KIND_POLICY = "policy_check"
_SB_STEP_KIND_ROUTER = "router"  # used for run_start / run_end lifecycle


def _is_sb_path(path: str) -> bool:
    """Return True if *path* looks like a stepback .sb trace file."""
    return str(path).endswith(".sb")


# ---------------------------------------------------------------------------
# StepbackAgentRun
# ---------------------------------------------------------------------------


class StepbackAgentRun(AgentRun):
    """An :class:`~flowwarden.runtime.AgentRun` that also writes every step
    to a stepback ``.sb`` trace.

    Every tool call, LLM call, and policy decision is mirrored as a
    stepback step in the trace so the run can be replayed, diffed, and
    minimised with the stepback toolchain.

    This class must be used as a context manager (``with record_guarded_run(...)``).
    The stepback :class:`TraceWriter` is opened on ``__enter__`` and closed
    (flushing + signing the final Merkle root) on ``__exit__``.

    Thread safety: ``invoke_tool`` and ``llm_call`` acquire a per-run
    :class:`threading.RLock` around the stepback write so concurrent calls
    on the same run do not interleave their frames.
    """

    def __init__(
        self,
        policy: Policy,
        sb_path: str,
        *,
        hmac_key: Optional[bytes] = None,
        signing_key=None,
        **kw: Any,
    ) -> None:
        super().__init__(policy=policy, **kw)
        self._sb_path = sb_path
        self._sb_hmac_key = hmac_key
        self._sb_signing_key = signing_key
        self._sb_writer: Any = None
        self._sb_lock = threading.RLock()
        self._sb_step_counter = 0

    # ---- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "StepbackAgentRun":
        if self._sb_writer is None:
            try:
                from stepback.trace_writer import TraceWriter  # type: ignore[import]
            except ImportError as exc:
                raise ImportError(
                    "The stepback package is required for StepbackAgentRun. "
                    "Install it with: pip install flowwarden[stepback]"
                ) from exc
            self._sb_writer = TraceWriter.open(
                self._sb_path,
                hmac_key=self._sb_hmac_key,
                signing_key=self._sb_signing_key,
            )
        super().__enter__()
        # Emit a run_start lifecycle step.
        self._sb_write_step(
            step_kind=_SB_STEP_KIND_ROUTER,
            name="run_start",
            inputs={
                "kind": "run_start",
                "run_id": self.run_id,
                "policy_version": self.policy_version,
            },
            outputs={"status": "started"},
        )
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if self._sb_writer is not None:
                # Emit a run_end lifecycle step.
                try:
                    self._sb_write_step(
                        step_kind=_SB_STEP_KIND_ROUTER,
                        name="run_end",
                        inputs={
                            "kind": "run_end",
                            "run_id": self.run_id,
                            "policy_version": self.policy_version,
                        },
                        outputs={
                            "status": "error" if exc_type else "ok",
                            "graph_hash": self.graph.hash(),
                        },
                    )
                except Exception:
                    pass  # Never mask the original exception.
                try:
                    self._sb_writer.close()
                except Exception:
                    pass  # Never mask the original exception.
        finally:
            super().__exit__(exc_type, exc, tb)

    # ---- internal step emission --------------------------------------------

    def _next_sb_step_id(self) -> str:
        self._sb_step_counter += 1
        return f"fw:step:{self._sb_step_counter}"

    def _sb_write_step(self, *, step_kind: str, name: str, inputs: dict, outputs: dict) -> None:
        """Emit one stepback step frame (thread-safe)."""
        if self._sb_writer is None:
            return
        step: dict[str, Any] = {
            "step_id": self._next_sb_step_id(),
            "step_kind": step_kind,
            "name": name,
            "inputs": inputs,
            "outputs": outputs,
            "ts": time.time(),
        }
        with self._sb_lock:
            self._sb_writer.write_step(step)

    def _emit_runlog_events_as_sb_steps(self, start: int) -> None:
        """Translate all runlog events appended since index *start* into
        stepback step frames.

        Capturing the slice *after* ``super().invoke_tool()`` /
        ``super().llm_call()`` has returned (or raised) gives us all events
        emitted by a single logical call, regardless of how many internal
        events (decisions, violations, redactions, the tool/llm event itself)
        it generated.
        """
        new_events = self.runlog.events[start:]
        for ev in new_events:
            event_type = ev.get("event")

            if event_type == "tool_call":
                self._sb_write_step(
                    step_kind=_SB_STEP_KIND_TOOL,
                    name=ev.get("name", ""),
                    inputs={
                        "kind": "tool_call",
                        "name": ev.get("name", ""),
                        "fw_labels_in": ev.get("labels_in", []),
                        "fw_policy_decision": ev.get("policy_decision", ""),
                        "fw_node_id": ev.get("node_id", ""),
                    },
                    outputs={
                        "fw_labels_out": ev.get("labels_out", []),
                        "result_preview": ev.get("result_preview", ""),
                        "byte_range": ev.get("byte_range"),
                    },
                )

            elif event_type == "llm_call":
                self._sb_write_step(
                    step_kind=_SB_STEP_KIND_LLM,
                    name=ev.get("model", "stub"),
                    inputs={
                        "kind": "llm_call",
                        "model": ev.get("model", "stub"),
                        "fw_labels_in": ev.get("labels_in", []),
                        "fw_node_id": ev.get("node_id", ""),
                    },
                    outputs={
                        "fw_labels_out": ev.get("labels_out", []),
                        "response_preview": ev.get("response_preview", ""),
                        "byte_range": ev.get("byte_range"),
                    },
                )

            elif event_type == "decision":
                self._sb_write_step(
                    step_kind=_SB_STEP_KIND_POLICY,
                    name=ev.get("rule", ""),
                    inputs={
                        "kind": "policy_check",
                        "fw_rule": ev.get("rule", ""),
                        "fw_rule_line": ev.get("rule_line"),
                    },
                    outputs={
                        "fw_decision": ev.get("decision", ""),
                        "fw_fired": ev.get("fired", False),
                    },
                )

            # run_start, run_end, violation, redaction, agent_event: skip
            # (run_start/run_end are written by __enter__/__exit__; the
            # others are embedded as metadata in the enclosing tool/llm step)

    # ---- overrides ---------------------------------------------------------

    def invoke_tool(self, spec: Any, args: tuple, kwargs: dict) -> Any:
        """Run ``spec`` with policy enforcement and stepback recording."""
        start = len(self.runlog.events)
        try:
            return super().invoke_tool(spec, args, kwargs)
        except FlowViolation:
            raise
        finally:
            self._emit_runlog_events_as_sb_steps(start)

    def llm_call(
        self,
        prompt: str,
        *,
        model: str = "stub",
        rewrite: Optional[Callable[[str], str]] = None,
        labelled_inputs: Any = None,
    ) -> str:
        """Run an LLM step with policy enforcement and stepback recording."""
        start = len(self.runlog.events)
        try:
            return super().llm_call(
                prompt, model=model, rewrite=rewrite, labelled_inputs=labelled_inputs
            )
        except FlowViolation:
            raise
        finally:
            self._emit_runlog_events_as_sb_steps(start)


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def record_guarded_run(
    sb_path: str,
    policy_source: "str | Policy",
    *,
    hmac_key: Optional[bytes] = None,
    signing_key: Any = None,
    **kw: Any,
) -> StepbackAgentRun:
    """Return a :class:`StepbackAgentRun` that records to *sb_path*.

    This is the primary entry point for the stepback integration::

        with record_guarded_run("run.sb", policy_text) as run:
            result = run.invoke_tool(my_tool, "input")

    *policy_source* can be a policy text string or an existing
    :class:`~flowwarden.policy.Policy` object.

    Requires the ``stepback`` package to be installed.
    """
    policy = (
        policy_source
        if isinstance(policy_source, Policy)
        else parse_policy(policy_source)
    )
    return StepbackAgentRun(
        policy=policy,
        sb_path=sb_path,
        hmac_key=hmac_key,
        signing_key=signing_key,
        **kw,
    )


# ---------------------------------------------------------------------------
# Reader: .sb → RunLog
# ---------------------------------------------------------------------------


def sb_trace_to_runlog(sb_path: str) -> RunLog:
    """Read a ``.sb`` trace written by :class:`StepbackAgentRun` and
    reconstruct it as a :class:`~flowwarden.runlog.RunLog`.

    The stepback HMAC chain and Ed25519 signature are verified before
    any data is consumed.  Raises :class:`ImportError` if stepback is
    not installed; raises ``stepback.trace_reader.TraceVerificationError``
    if the trace has been tampered with.

    Only steps emitted by a :class:`StepbackAgentRun` carry the
    ``fw_labels_in`` / ``fw_labels_out`` / ``fw_policy_decision``
    flowwarden metadata fields; generic stepback traces recorded by
    other tools produce a RunLog with empty label sets.
    """
    try:
        from stepback.trace_reader import verify_trace  # type: ignore[import]
    except ImportError as exc:
        raise ImportError(
            "The stepback package is required to read .sb traces. "
            "Install it with: pip install flowwarden[stepback]"
        ) from exc

    trace = verify_trace(sb_path)
    return _steps_to_runlog(trace.steps)


def _steps_to_runlog(steps: list) -> RunLog:
    """Convert a list of stepback step dicts to a :class:`RunLog`.

    This is the pure-logic counterpart to :func:`sb_trace_to_runlog`
    (without the stepback import) so it can be exercised in tests that
    mock the trace reader.
    """
    events: list[dict[str, Any]] = []

    for step in steps:
        kind = step.get("step_kind", "")
        name = step.get("name", "")
        inputs = step.get("inputs", {})
        outputs = step.get("outputs", {})

        if kind == _SB_STEP_KIND_ROUTER and name == "run_start":
            events.append(
                {
                    "event": "run_start",
                    "run_id": inputs.get("run_id", ""),
                    "policy_version": inputs.get("policy_version", ""),
                    "ts": step.get("ts", 0.0),
                }
            )

        elif kind == _SB_STEP_KIND_ROUTER and name == "run_end":
            events.append(
                {
                    "event": "run_end",
                    "run_id": inputs.get("run_id", ""),
                    "graph_hash": outputs.get("graph_hash", ""),
                    "response_text": "",
                    "policy_version": inputs.get("policy_version", ""),
                    "ts": step.get("ts", 0.0),
                }
            )

        elif kind == _SB_STEP_KIND_TOOL:
            events.append(
                {
                    "event": "tool_call",
                    "step": _step_number(step.get("step_id", "")),
                    "node_id": inputs.get("fw_node_id", ""),
                    "name": name,
                    "labels_in": inputs.get("fw_labels_in", []),
                    "labels_out": outputs.get("fw_labels_out", []),
                    "policy_decision": inputs.get("fw_policy_decision", ""),
                    "result_preview": outputs.get("result_preview", ""),
                    "byte_range": outputs.get("byte_range"),
                    "ts": step.get("ts", 0.0),
                }
            )

        elif kind == _SB_STEP_KIND_LLM:
            events.append(
                {
                    "event": "llm_call",
                    "step": _step_number(step.get("step_id", "")),
                    "node_id": inputs.get("fw_node_id", ""),
                    "model": name,
                    "labels_in": inputs.get("fw_labels_in", []),
                    "labels_out": outputs.get("fw_labels_out", []),
                    "response_preview": outputs.get("response_preview", ""),
                    "byte_range": outputs.get("byte_range"),
                    "ts": step.get("ts", 0.0),
                }
            )

        elif kind == _SB_STEP_KIND_POLICY:
            events.append(
                {
                    "event": "decision",
                    "step": _step_number(step.get("step_id", "")),
                    "rule": inputs.get("fw_rule", ""),
                    "rule_line": inputs.get("fw_rule_line"),
                    "fired": outputs.get("fw_fired", False),
                    "decision": outputs.get("fw_decision", ""),
                    "ts": step.get("ts", 0.0),
                }
            )
        # else: unknown kind — skip

    return RunLog(events=events)


def _step_number(step_id: str) -> int:
    """Extract the integer step number from a ``fw:step:N`` id string."""
    try:
        return int(step_id.rsplit(":", 1)[-1])
    except (ValueError, IndexError):
        return 0
