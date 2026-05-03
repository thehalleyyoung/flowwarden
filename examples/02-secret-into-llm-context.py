# Example 02: Secret tokens must never enter the LLM context window
#
# README §Use cases / Section 5 starter rule:
#   forbid label(secret) flow_to llm_call(*).
#
# Demonstrates that flowwarden raises FlowViolation BEFORE the rewriter
# is ever invoked, so the secret bytes never reach a vendor LLM.
#
# Run with: PYTHONPATH=. python3 examples/02-secret-into-llm-context.py

from flowwarden import FlowViolation, Label, install, tool
from flowwarden.tools import clear_registry


SECRET = Label("secret", level="restricted")


POLICY = """
forbid label(secret) flow_to llm_call(*).
"""


@tool(returns=SECRET)
def read_api_key(name: str) -> str:
    return f"sk-prod-{name}-DO-NOT-LEAK"


def _captured_llm_calls() -> list[str]:
    seen: list[str] = []

    def rewriter(prompt: str) -> str:
        seen.append(prompt)
        return prompt

    rewriter.seen = seen  # type: ignore[attr-defined]
    return rewriter  # type: ignore[return-value]


SCENARIO = {
    "id": "02-secret-into-llm-context",
    "title": "Secret tokens must never enter the LLM context window",
    "policy": POLICY,
    "expected_violation": True,
    "expected_sink_kind": "llm",
}


def run() -> dict:
    clear_registry()
    rewriter = _captured_llm_calls()
    raised = False
    with install(POLICY) as agent:
        # Re-register inside the context so test isolation works.
        @tool(returns=SECRET)
        def read_api_key(name: str) -> str:  # noqa: F811
            return f"sk-prod-{name}-DO-NOT-LEAK"

        secret_value = read_api_key("billing")
        try:
            agent.llm_call(
                f"Summarise this configuration blob: {secret_value}",
                model="gpt-4o-2026-03",
                rewrite=rewriter,
            )
        except FlowViolation as exc:
            raised = True
            violation = str(exc)
        else:
            violation = ""
    return {
        "raised": raised,
        "rewriter_calls": list(getattr(rewriter, "seen", [])),
        "violation_text": violation,
        "decisions": agent.decisions,
        "graph": agent.graph,
    }


if __name__ == "__main__":
    result = run()
    print("FlowViolation raised:", result["raised"])
    print("LLM rewriter never called:", not result["rewriter_calls"])
    print()
    print(result["violation_text"])
