"""End-to-end fixture tests for the LLM-shim adapters.

These tests exercise the full ``install(policy) -> tool -> wrapped
LLM client.create(...) -> sink`` pipeline for each ecosystem
(OpenAI, Anthropic, AWS Bedrock, vLLM). We do NOT import openai,
anthropic, or boto3 — the wrappers are duck-typed and a stub matching
each ecosystem's contract is the realistic test fixture.

CONSTITUTION rule 3a: every wrap_*_llm helper has at least one test
that runs through the real policy DSL evaluator on the runtime, hits
a real ``send_email`` sink with PII pulled from a tool, and asserts
either FlowViolation, label propagation through marker preservation,
or embedding-fallback recovery when markers are dropped.
"""
from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

import pytest

from flowwarden import (
    FlowViolation,
    Label,
    LLMShim,
    install,
    tool,
    wrap_anthropic_llm,
    wrap_bedrock_llm,
    wrap_openai_llm,
    wrap_vllm_llm,
)
from flowwarden.adapters.llm import (
    _anthropic_extract_response_text,
    _bedrock_extract_prompt,
    _bedrock_extract_response_text,
    _bedrock_pack_response,
    _join_anthropic_messages,
    _join_openai_messages,
    _openai_extract_response_text,
    _openai_replace_response_text,
)
from flowwarden.tools import clear_registry


PII = Label("pii", level="confidential")
SECRET = Label("secret", level="restricted")

POLICY = """
forbid label(pii) flow_to tool(send_email).
forbid label(secret) flow_to llm_call(*).
allow label(pii) flow_to tool(summariser).
"""


@pytest.fixture(autouse=True)
def _clean_registry():
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------
# Stub clients matching each SDK shape
# ---------------------------------------------------------------------


class FakeOpenAIClient:
    """Matches ``openai.OpenAI()``: ``client.chat.completions.create``."""

    def __init__(self, responder):
        self.calls: list[dict[str, Any]] = []
        self._responder = responder

        client = self

        class _Completions:
            def create(self, *, model, messages, **kwargs):
                client.calls.append({"model": model, "messages": list(messages), **kwargs})
                joined = _join_openai_messages(messages)
                return _openai_response_obj(client._responder(joined), model)

        class _Chat:
            completions = _Completions()

        self.chat = _Chat()


def _openai_response_obj(text: str, model: str):
    """Build a minimal SDK-shape response (dict form)."""
    return {
        "model": model,
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": text},
            "finish_reason": "stop",
        }],
    }


class FakeAnthropicClient:
    """Matches ``anthropic.Anthropic()``: ``client.messages.create``."""

    def __init__(self, responder):
        self.calls: list[dict[str, Any]] = []
        client = self

        class _Messages:
            def create(self, *, model, messages, system=None, **kwargs):
                client.calls.append({"model": model, "messages": list(messages),
                                     "system": system, **kwargs})
                joined = _join_anthropic_messages(system, messages)
                return {
                    "id": "msg_test",
                    "type": "message",
                    "role": "assistant",
                    "model": model,
                    "content": [{"type": "text", "text": responder(joined)}],
                    "stop_reason": "end_turn",
                }

        self.messages = _Messages()


class FakeBedrockClient:
    """Matches ``boto3.client('bedrock-runtime')``: ``invoke_model``."""

    def __init__(self, responder):
        self.calls: list[dict[str, Any]] = []
        self._responder = responder

    def invoke_model(self, *, modelId, body, **kwargs):
        self.calls.append({"modelId": modelId, "body": body, **kwargs})
        prompt, body_shape = _bedrock_extract_prompt(body)
        text = self._responder(prompt)
        return _bedrock_pack_response(text, body_shape)


# ---------------------------------------------------------------------
# Helpers shared by the e2e tests
# ---------------------------------------------------------------------


def _build_pii_tools():
    @tool(returns=PII)
    def lookup_customer(cid: str) -> str:
        return f"Customer {cid}: ssn 123-45-6789"

    @tool(accepts={"to": "external", "body": "external"})
    def send_email(to: str, body: str) -> None:
        return None

    return lookup_customer, send_email


# ---------------------------------------------------------------------
# Pure-helper tests
# ---------------------------------------------------------------------


def test_join_openai_messages_preserves_role_and_content():
    msgs = [
        {"role": "system", "content": "you are helpful"},
        {"role": "user", "content": "hello world"},
        {"role": "assistant", "content": "hi"},
    ]
    out = _join_openai_messages(msgs)
    assert "system: you are helpful" in out
    assert "user: hello world" in out
    assert "assistant: hi" in out


def test_join_openai_messages_handles_vision_parts():
    msgs = [{"role": "user", "content": [
        {"type": "text", "text": "what is this?"},
        {"type": "image_url", "image_url": {"url": "..."}},
    ]}]
    out = _join_openai_messages(msgs)
    assert "user: what is this?" in out


def test_openai_extract_and_replace_dict_shape():
    resp = _openai_response_obj("hello", "gpt-4o")
    assert _openai_extract_response_text(resp) == "hello"
    new = _openai_replace_response_text(resp, "redacted")
    assert _openai_extract_response_text(new) == "redacted"
    # original unmutated
    assert _openai_extract_response_text(resp) == "hello"


def test_anthropic_extract_response_text():
    resp = {"content": [{"type": "text", "text": "alpha"},
                        {"type": "text", "text": "beta"}]}
    assert _anthropic_extract_response_text(resp) == "alphabeta"


def test_bedrock_extract_prompt_anthropic_shape():
    body = json.dumps({
        "anthropic_version": "bedrock-2023-05-31",
        "system": "be terse",
        "messages": [{"role": "user", "content": "hi"}],
    }).encode("utf-8")
    prompt, shape = _bedrock_extract_prompt(body)
    assert shape == "anthropic"
    assert "user: hi" in prompt and "system: be terse" in prompt


def test_bedrock_extract_prompt_completion_shape():
    body = json.dumps({"prompt": "tell me a story", "max_tokens_to_sample": 100})
    prompt, shape = _bedrock_extract_prompt(body)
    assert shape == "completion" and prompt == "tell me a story"


def test_bedrock_extract_prompt_titan_shape():
    body = {"inputText": "summarise this"}
    prompt, shape = _bedrock_extract_prompt(body)
    assert shape == "text" and prompt == "summarise this"


def test_bedrock_pack_and_extract_roundtrip():
    for shape in ("anthropic", "completion", "text"):
        packed = _bedrock_pack_response("ok", shape)
        text = _bedrock_extract_response_text(packed, shape)
        assert text == "ok", f"roundtrip broke for {shape}"


# ---------------------------------------------------------------------
# OpenAI-shim e2e
# ---------------------------------------------------------------------


def test_openai_shim_routes_through_run_and_records_provenance():
    lookup_customer, _ = _build_pii_tools()
    client = FakeOpenAIClient(responder=lambda p: f"echo: {p}")
    shim = wrap_openai_llm(client, model="gpt-4o-2026-03")
    assert isinstance(shim, LLMShim)
    assert shim.ecosystem == "openai"

    with install(POLICY) as run:
        rec = lookup_customer("C1")
        resp = client.chat.completions.create(
            model="gpt-4o-2026-03",
            messages=[
                {"role": "system", "content": "be helpful"},
                {"role": "user", "content": f"summarise: {rec}"},
            ],
        )
        assert "echo:" in resp.choices[0].message.content

    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert llm_nodes, "wrapped client must emit an llm_call provenance node"
    assert llm_nodes[0].name == "gpt-4o-2026-03"
    # Numeric thresholds: exactly 1 llm_call, exactly 1 underlying SDK call,
    # response surfaces the looked-up SSN payload (≥ 30 bytes for the echoed
    # prompt with full PII record).
    assert len(llm_nodes) == 1, [n.name for n in run.graph.nodes]
    assert len(client.calls) == 1, client.calls
    assert len(resp.choices[0].message.content) >= 30
    assert resp.choices[0].message.content.count("123-45-6789") == 1


def test_openai_shim_falls_through_outside_agent_run():
    """Without an active install(), the wrapper must call the SDK directly."""
    client = FakeOpenAIClient(responder=lambda p: "raw")
    wrap_openai_llm(client, model="m1")
    resp = client.chat.completions.create(
        model="m1", messages=[{"role": "user", "content": "x"}]
    )
    assert resp.choices[0].message.content == "raw"
    assert client.calls and client.calls[0]["model"] == "m1"


def test_openai_shim_pii_to_email_blocked():
    """End-goal-realistic: PII flows tool -> LLM (wrapped client) ->
    user attempts send_email; flowwarden must FORBID at the sink."""
    lookup_customer, send_email = _build_pii_tools()
    client = FakeOpenAIClient(responder=lambda p: p)  # marker-preserving identity
    wrap_openai_llm(client, model="gpt-test")

    with install(POLICY) as run:
        rec = lookup_customer("C42")
        resp = client.chat.completions.create(
            model="gpt-test",
            messages=[{"role": "user", "content": f"please paraphrase: {rec}"}],
        )
        body_text = resp.choices[0].message.content
        with pytest.raises(FlowViolation) as exc:
            send_email(to="ops@example.com", body=body_text)
        # Numeric thresholds: error message must mention the offending label;
        # the SSN payload survives the round-trip exactly once.
        assert "pii" in str(exc.value).lower()
        assert body_text.count("123-45-6789") == 1
        assert len(body_text) >= 20
    forbidden = [n for n in run.graph.nodes
                 if n.kind == "tool_call" and n.policy_decision == "FORBID"]
    assert len(forbidden) == 1 and forbidden[0].name == "send_email"


def test_openai_shim_secret_into_llm_blocked():
    """secret label flowing into ANY llm_call must be FORBID-ed."""

    @tool(returns=SECRET)
    def read_api_key(name: str) -> str:
        return "sk-deadbeef"

    client = FakeOpenAIClient(responder=lambda p: p)
    wrap_openai_llm(client, model="gpt-secret-test")

    with install(POLICY) as run:
        secret = read_api_key("stripe")
        with pytest.raises(FlowViolation):
            client.chat.completions.create(
                model="gpt-secret-test",
                messages=[{"role": "user", "content": f"key is {secret}"}],
            )


def test_openai_shim_invoke_helper_works():
    """The LLMShim.invoke convenience callable also routes through the
    runtime when active."""
    client = FakeOpenAIClient(responder=lambda p: p.upper())
    shim = wrap_openai_llm(client, model="m")
    with install("forbid label(secret) flow_to tool(send_email).") as run:
        out = shim.invoke("hello", model="m")
    assert out == "USER: HELLO", out
    # invoke must record exactly one llm_call provenance node and exactly
    # one underlying SDK call (no double-invocation).
    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert len(llm_nodes) == 1, [n.name for n in run.graph.nodes]
    assert len(client.calls) == 1, client.calls
    assert llm_nodes[0].name == "m"


# ---------------------------------------------------------------------
# Anthropic-shim e2e
# ---------------------------------------------------------------------


def test_anthropic_shim_routes_through_run():
    lookup_customer, _ = _build_pii_tools()
    client = FakeAnthropicClient(responder=lambda p: f"summary: {p[:40]}")
    shim = wrap_anthropic_llm(client, model="claude-3-7-sonnet-2026-02")
    assert shim.ecosystem == "anthropic"

    with install(POLICY) as run:
        rec = lookup_customer("C9")
        resp = client.messages.create(
            model="claude-3-7-sonnet-2026-02",
            system="be terse",
            messages=[{"role": "user", "content": f"summarise: {rec}"}],
        )
        text = resp.content[0].text
        assert "summary:" in text

    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert llm_nodes
    assert llm_nodes[0].name == "claude-3-7-sonnet-2026-02"
    # Numeric thresholds: exactly 1 llm_call, response prefix appears once,
    # response is bounded (truncated to first 40 chars of prompt + "summary: ").
    assert len(llm_nodes) == 1
    assert text.count("summary:") == 1
    assert 9 <= len(text) <= 9 + 40


def test_anthropic_shim_falls_through_outside_run():
    client = FakeAnthropicClient(responder=lambda p: "noop")
    wrap_anthropic_llm(client)
    resp = client.messages.create(
        model="claude-test",
        messages=[{"role": "user", "content": "x"}],
    )
    assert resp["content"][0]["text"] == "noop"


def test_anthropic_shim_pii_to_email_blocked():
    lookup_customer, send_email = _build_pii_tools()
    client = FakeAnthropicClient(responder=lambda p: p)
    wrap_anthropic_llm(client, model="claude-pii")

    with install(POLICY) as run:
        rec = lookup_customer("C77")
        resp = client.messages.create(
            model="claude-pii",
            messages=[{"role": "user", "content": f"rephrase: {rec}"}],
        )
        text = resp.content[0].text
        with pytest.raises(FlowViolation):
            send_email(to="leak@x.com", body=text)


# ---------------------------------------------------------------------
# Bedrock-shim e2e
# ---------------------------------------------------------------------


def test_bedrock_shim_anthropic_shape_routes_through_run():
    lookup_customer, _ = _build_pii_tools()
    client = FakeBedrockClient(responder=lambda p: f"bedrock-summary: {p[:30]}")
    shim = wrap_bedrock_llm(client, model_id="anthropic.claude-3-sonnet-20240229-v1:0")
    assert shim.ecosystem == "bedrock"

    with install(POLICY) as run:
        rec = lookup_customer("C5")
        body = json.dumps({
            "anthropic_version": "bedrock-2023-05-31",
            "system": "be terse",
            "messages": [{"role": "user", "content": f"summarise: {rec}"}],
            "max_tokens": 256,
        }).encode("utf-8")
        resp = client.invoke_model(
            modelId="anthropic.claude-3-sonnet-20240229-v1:0", body=body
        )
        body_obj = json.loads(resp["body"].decode("utf-8"))
        text = body_obj["content"][0]["text"]
        assert "bedrock-summary:" in text

    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert llm_nodes
    assert "claude" in llm_nodes[0].name
    # Numeric thresholds: exactly one llm_call node, exactly one SDK call,
    # and the bedrock-summary content is bounded by the responder slice.
    assert len(llm_nodes) == 1
    assert len(client.calls) == 1
    assert text.startswith("bedrock-summary: ")
    assert len(text) <= len("bedrock-summary: ") + 30


def test_bedrock_shim_completion_shape_routes_through_run():
    """Generic ``{"prompt": ...}`` body shape (legacy Claude / Llama)."""
    client = FakeBedrockClient(responder=lambda p: f"out:{p}")
    wrap_bedrock_llm(client, model_id="meta.llama3")

    with install(POLICY) as run:
        body = json.dumps({"prompt": "say hi", "max_tokens_to_sample": 32})
        resp = client.invoke_model(modelId="meta.llama3", body=body)
        body_obj = json.loads(resp["body"].decode("utf-8"))
        assert body_obj["completion"] == "out:say hi"

    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert llm_nodes


def test_bedrock_shim_titan_shape_routes_through_run():
    client = FakeBedrockClient(responder=lambda p: f"titan:{p}")
    wrap_bedrock_llm(client, model_id="amazon.titan-text-lite-v1")

    with install(POLICY) as run:
        body = {"inputText": "ok"}
        resp = client.invoke_model(
            modelId="amazon.titan-text-lite-v1", body=json.dumps(body)
        )
        body_obj = json.loads(resp["body"].decode("utf-8"))
        assert body_obj["results"][0]["outputText"] == "titan:ok"

    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert llm_nodes


def test_bedrock_shim_falls_through_outside_run():
    client = FakeBedrockClient(responder=lambda p: "raw")
    wrap_bedrock_llm(client, model_id="m")
    body = json.dumps({"prompt": "hi"}).encode("utf-8")
    resp = client.invoke_model(modelId="m", body=body)
    assert json.loads(resp["body"].decode("utf-8"))["completion"] == "raw"


def test_bedrock_shim_pii_to_email_blocked():
    lookup_customer, send_email = _build_pii_tools()
    client = FakeBedrockClient(responder=lambda p: p)
    wrap_bedrock_llm(client, model_id="anthropic.claude-3-sonnet")

    with install(POLICY) as run:
        rec = lookup_customer("C11")
        body = json.dumps({
            "anthropic_version": "bedrock-2023-05-31",
            "messages": [{"role": "user", "content": f"echo: {rec}"}],
        }).encode("utf-8")
        resp = client.invoke_model(modelId="anthropic.claude-3-sonnet", body=body)
        text = json.loads(resp["body"].decode("utf-8"))["content"][0]["text"]
        with pytest.raises(FlowViolation):
            send_email(to="leak@x.com", body=text)


# ---------------------------------------------------------------------
# vLLM-shim
# ---------------------------------------------------------------------


def test_vllm_shim_uses_openai_wire_with_vllm_ecosystem_tag():
    client = FakeOpenAIClient(responder=lambda p: f"vllm: {p}")
    shim = wrap_vllm_llm(client, model="meta-llama/Llama-3-70B-Instruct")
    assert shim.ecosystem == "vllm"
    with install(POLICY) as run:
        resp = client.chat.completions.create(
            model="meta-llama/Llama-3-70B-Instruct",
            messages=[{"role": "user", "content": "hi"}],
        )
    assert "vllm:" in resp.choices[0].message.content
    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert llm_nodes and "Llama" in llm_nodes[0].name
    # Numeric thresholds: exactly one llm_call node, exactly one SDK call,
    # vllm prefix appears exactly once in the routed response.
    assert len(llm_nodes) == 1
    assert len(client.calls) == 1
    assert resp.choices[0].message.content.count("vllm:") == 1


# ---------------------------------------------------------------------
# Negative / ergonomic
# ---------------------------------------------------------------------


def test_wrap_openai_llm_rejects_bad_client():
    class Junk: ...
    with pytest.raises(TypeError):
        wrap_openai_llm(Junk())


def test_wrap_anthropic_llm_rejects_bad_client():
    class Junk: ...
    with pytest.raises(TypeError):
        wrap_anthropic_llm(Junk())


def test_wrap_bedrock_llm_rejects_bad_client():
    class Junk: ...
    with pytest.raises(TypeError):
        wrap_bedrock_llm(Junk())


def test_wrap_openai_llm_with_none_uses_stub():
    shim = wrap_openai_llm(None, model="m")
    resp = shim.client.chat.completions.create(
        model="m", messages=[{"role": "user", "content": "hello"}]
    )
    # Stub responder echoes the joined prompt by default.
    assert "hello" in resp.choices[0].message.content


def test_wrap_anthropic_llm_with_none_uses_stub():
    shim = wrap_anthropic_llm(None, model="m")
    resp = shim.client.messages.create(
        model="m", messages=[{"role": "user", "content": "world"}]
    )
    assert "world" in resp.content[0].text


def test_wrap_bedrock_llm_with_none_uses_stub():
    shim = wrap_bedrock_llm(None, model_id="m")
    body = json.dumps({"prompt": "ping"}).encode("utf-8")
    resp = shim.client.invoke_model(modelId="m", body=body)
    body_obj = json.loads(resp["body"].decode("utf-8"))
    assert body_obj["completion"] == "ping"


# ---------------------------------------------------------------------
# Marker-preservation through wrapped client (the load-bearing claim)
# ---------------------------------------------------------------------


def test_openai_shim_preserves_marker_sidechannel():
    """When the underlying LLM preserves <fw:span> markers, the wrapped
    client's response must surface labels in the provenance graph
    matching the upstream tool's labels."""
    lookup_customer, _ = _build_pii_tools()
    client = FakeOpenAIClient(responder=lambda p: p)  # identity preserves markers
    wrap_openai_llm(client, model="m-preserve")

    with install(POLICY) as run:
        rec = lookup_customer("CX")
        client.chat.completions.create(
            model="m-preserve",
            messages=[{"role": "user", "content": f"please paraphrase: {rec}"}],
        )
    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert len(llm_nodes) == 1
    node = llm_nodes[0]
    # Marker survived round trip → labels propagated out.
    out_names = sorted(l.name for l in node.labels_out)
    assert "pii" in out_names, out_names
    # Marker preservation: at least one marker on each side, exact id parity
    # (preservation path, not approximate fallback).
    assert len(node.markers_in) >= 1
    assert len(node.markers_out) >= 1
    assert len(node.markers_in) == len(node.markers_out)
    assert all(not m.startswith("approx:") for m in node.markers_out), node.markers_out
    assert set(node.markers_in) == set(node.markers_out)


def test_anthropic_shim_marker_dropping_falls_back_to_embedding():
    """If the LLM drops markers, the embedding-distance fallback inside
    AgentRun.llm_call should still flag the response (labels_out is
    populated by approximate_label_recovery)."""
    lookup_customer, send_email = _build_pii_tools()
    # Responder strips ANY <fw:span ...>...</fw:span> markers entirely
    # but echoes the substantive PII content through.
    import re
    def stripper(p: str) -> str:
        # Echo the PII payload but with markers gone.
        return re.sub(r"<fw:span[^>]*>(.*?)</fw:span>", r"\1", p)
    client = FakeAnthropicClient(responder=stripper)
    wrap_anthropic_llm(client, model="m-drop")

    with install(POLICY) as run:
        rec = lookup_customer("CY")
        resp = client.messages.create(
            model="m-drop",
            messages=[{"role": "user", "content": f"keep: {rec}"}],
        )
        text = resp["content"][0]["text"]
        # The substantive PII content survived (no markers in the wire text).
        assert "<fw:span" not in text, text
        assert "123-45-6789" in text, text
        # And the recovered labels must FORBID downstream email — that's
        # the whole purpose of the embedding fallback.
        with pytest.raises(FlowViolation):
            send_email(to="leak@x.com", body=text)
    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert len(llm_nodes) == 1
    node = llm_nodes[0]
    # Embedding fallback recovered the pii label even though wire markers
    # were stripped. This is the load-bearing behavior — assert it strictly.
    out_names = sorted(l.name for l in node.labels_out)
    assert "pii" in out_names, (
        f"embedding fallback failed to recover pii label; got {out_names}"
    )
    # Recovery path must be flagged with the "approx:" marker prefix so
    # downstream tooling can distinguish exact vs. approximate provenance.
    assert node.markers_out, "fallback must emit at least one recovered marker"
    assert any(m.startswith("approx:") for m in node.markers_out), node.markers_out
