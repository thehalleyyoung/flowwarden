"""LLM-shim adapters: wrap OpenAI / Anthropic / Bedrock / vLLM clients.

The README v0.1 spec calls out four LLM ecosystems whose client calls
flowwarden must transparently route through
:meth:`flowwarden.runtime.AgentRun.llm_call` so the marker sidechannel,
embedding-distance fallback, redaction, temporal rules, and the
provenance-graph ``llm_call`` node all happen automatically when an
agent invokes its model.

* **OpenAI chat-completions** — ``client.chat.completions.create(model=,
  messages=[{"role","content"}, ...])`` returning an object whose
  ``choices[0].message.content`` is a string.
* **Anthropic Messages** — ``client.messages.create(model=,
  system=, messages=[{"role","content"}, ...])`` returning an object
  whose ``.content`` is a list of blocks each with ``.text``.
* **AWS Bedrock Runtime** — ``client.invoke_model(modelId=, body=...)``
  with a JSON body shape that depends on the underlying model
  (Claude-on-Bedrock, Titan, Llama-on-Bedrock, ...). We support the
  Anthropic-Claude-on-Bedrock JSON shape (the dominant one) and a
  generic ``{"prompt": ...}`` / ``{"completion": ...}`` shape.
* **vLLM** — vLLM serves an OpenAI-compatible ``/v1/chat/completions``
  endpoint, so ``wrap_vllm_llm`` is a thin alias of
  ``wrap_openai_llm`` that records ``adapter_source="vllm"`` for the
  provenance graph.

We do NOT import ``openai``, ``anthropic``, or ``boto3`` at module
load. The clients are duck-typed; a stub matching the contract works
exactly like the real SDK for testing and for users who haven't
installed the upstream package.

Outside an active :class:`~flowwarden.runtime.AgentRun` every shim
falls through to the underlying SDK call so the wrapped client remains
a drop-in replacement in unit tests that don't install a flowwarden
policy.
"""
from __future__ import annotations

import functools
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from ..labels import LabelSet


# ---------------------------------------------------------------------
# Common helpers
# ---------------------------------------------------------------------


@dataclass
class LLMShim:
    """Generic descriptor returned by every ``wrap_*_llm`` helper.

    Attributes:
        client:   the wrapped (or replacement) client object the user
                  should call from now on.
        ecosystem: ``"openai" | "anthropic" | "bedrock" | "vllm"``.
        model:    the default model id baked into the shim, if any.
        invoke:   the callable that runs a single ``(prompt, model) ->
                  text`` round-trip through flowwarden's
                  :meth:`AgentRun.llm_call` (exposed for direct use in
                  tests and for adapters that prefer not to touch the
                  underlying SDK shape).
    """

    client: Any
    ecosystem: str
    model: str | None
    invoke: Callable[..., str]
    extra: Mapping[str, Any] = field(default_factory=dict)

    def __call__(self, prompt: str, *, model: str | None = None) -> str:
        return self.invoke(prompt, model=model or self.model or "stub")


def _route_through_run(
    *,
    prompt: str,
    model: str,
    raw_call: Callable[[str], str],
    labelled_inputs: Sequence[tuple[str, LabelSet]] | None = None,
) -> str:
    """If a flowwarden run is active, route through ``llm_call``; else
    invoke ``raw_call`` directly.

    ``raw_call`` receives the (possibly marker-injected) prompt and is
    expected to return the model's textual response. Outside of a
    flowwarden run we simply call ``raw_call(prompt)`` so the wrapped
    SDK behaves identically to the unwrapped one.
    """
    from ..runtime import current_run

    run = current_run()
    if run is None:
        return raw_call(prompt)
    return run.llm_call(
        prompt,
        model=model,
        rewrite=raw_call,
        labelled_inputs=labelled_inputs,
    )


def _join_openai_messages(messages: Sequence[Mapping[str, Any]]) -> str:
    """Flatten an OpenAI ``messages=[...]`` array into a single prompt
    string suitable for marker-sidechannel scanning.

    We preserve role boundaries with ``{role}: {content}`` lines so
    marker-replacement still finds tainted substrings exactly as they
    appeared in the original message bodies.
    """
    parts: list[str] = []
    for m in messages:
        role = str(m.get("role", "user"))
        content = m.get("content", "")
        if isinstance(content, list):
            # OpenAI vision / tool-result shapes use a list of parts.
            text_parts: list[str] = []
            for c in content:
                if isinstance(c, Mapping):
                    if c.get("type") == "text":
                        text_parts.append(str(c.get("text", "")))
                    elif "text" in c:
                        text_parts.append(str(c.get("text", "")))
                else:
                    text_parts.append(str(c))
            content = "\n".join(text_parts)
        parts.append(f"{role}: {content}")
    return "\n".join(parts)


def _join_anthropic_messages(
    system: str | None, messages: Sequence[Mapping[str, Any]]
) -> str:
    """Flatten Anthropic ``system=`` + ``messages=`` into a single prompt
    string. Anthropic content blocks may be ``{"type":"text","text":...}``
    or plain strings.
    """
    parts: list[str] = []
    if system:
        parts.append(f"system: {system}")
    for m in messages:
        role = str(m.get("role", "user"))
        content = m.get("content", "")
        if isinstance(content, list):
            text_parts: list[str] = []
            for c in content:
                if isinstance(c, Mapping):
                    if c.get("type") == "text":
                        text_parts.append(str(c.get("text", "")))
                    elif "text" in c:
                        text_parts.append(str(c.get("text", "")))
                else:
                    text_parts.append(str(c))
            content = "\n".join(text_parts)
        parts.append(f"{role}: {content}")
    return "\n".join(parts)


# ---------------------------------------------------------------------
# OpenAI chat-completions shim
# ---------------------------------------------------------------------


class _OpenAIMessage:
    """Tiny stand-in matching ``ChatCompletionMessage``."""

    def __init__(self, content: str, role: str = "assistant"):
        self.content = content
        self.role = role

    def __getitem__(self, key: str) -> Any:
        return {"content": self.content, "role": self.role}[key]


class _OpenAIChoice:
    def __init__(self, content: str, index: int = 0, finish_reason: str = "stop"):
        self.message = _OpenAIMessage(content)
        self.index = index
        self.finish_reason = finish_reason

    def __getitem__(self, key: str) -> Any:
        return {
            "message": {"content": self.message.content, "role": self.message.role},
            "index": self.index,
            "finish_reason": self.finish_reason,
        }[key]


class _OpenAIChatCompletion:
    """Minimal SDK-shape response object."""

    def __init__(self, content: str, model: str):
        self.choices = [_OpenAIChoice(content)]
        self.model = model
        self.object = "chat.completion"

    def __getitem__(self, key: str) -> Any:
        if key == "choices":
            return [c[key] if False else {
                "message": {"content": c.message.content, "role": c.message.role},
                "index": c.index,
                "finish_reason": c.finish_reason,
            } for c in self.choices]
        if key == "model":
            return self.model
        if key == "object":
            return self.object
        raise KeyError(key)


def _openai_extract_response_text(resp: Any) -> str:
    """Pull the assistant's text from an OpenAI ChatCompletion-shape
    object or dict. Returns empty string if no text is found.
    """
    if resp is None:
        return ""
    if isinstance(resp, str):
        return resp
    # Dict shape (responses parsed from JSON).
    if isinstance(resp, Mapping):
        choices = resp.get("choices")
        if choices:
            msg = choices[0].get("message") if isinstance(choices[0], Mapping) else None
            if msg and isinstance(msg, Mapping):
                return str(msg.get("content", ""))
        return str(resp.get("content", ""))
    # SDK object shape.
    choices = getattr(resp, "choices", None)
    if choices:
        msg = getattr(choices[0], "message", None)
        if msg is not None:
            return str(getattr(msg, "content", "") or "")
    return str(getattr(resp, "content", "") or "")


def _openai_replace_response_text(resp: Any, new_text: str) -> Any:
    """Return ``resp`` with the assistant's text replaced by
    ``new_text``. Mutates SDK-style objects in place; returns a new
    dict for dict-style responses.
    """
    if isinstance(resp, str) or resp is None:
        return new_text
    if isinstance(resp, Mapping):
        out = dict(resp)
        choices = list(out.get("choices") or [])
        if choices and isinstance(choices[0], Mapping):
            ch0 = dict(choices[0])
            msg = dict(ch0.get("message") or {})
            msg["content"] = new_text
            ch0["message"] = msg
            choices[0] = ch0
            out["choices"] = choices
        else:
            out["content"] = new_text
        return out
    choices = getattr(resp, "choices", None)
    if choices:
        msg = getattr(choices[0], "message", None)
        if msg is not None:
            try:
                setattr(msg, "content", new_text)
            except Exception:
                pass
    return resp


def wrap_openai_llm(
    client: Any,
    *,
    model: str | None = None,
    ecosystem: str = "openai",
) -> LLMShim:
    """Wrap an OpenAI client so ``client.chat.completions.create(...)``
    routes through flowwarden when an :class:`AgentRun` is active.

    The returned :class:`LLMShim` exposes ``client`` — the same object
    you pass in (mutated to install the wrapper). Call it exactly as
    you would the original SDK::

        shim = wrap_openai_llm(openai_client, model="gpt-4o-2026-03")
        with install("policy.fw"):
            resp = shim.client.chat.completions.create(
                model="gpt-4o-2026-03",
                messages=[{"role": "user", "content": "hi"}],
            )

    If ``client`` is ``None`` we synthesise a stub client whose
    ``chat.completions.create`` returns a deterministic echo response;
    this keeps the shim trivially testable without a real SDK.
    """
    if client is None:
        client = _StubOpenAIClient()

    # Walk the SDK's nested attribute path.
    chat = getattr(client, "chat", None)
    completions = getattr(chat, "completions", None) if chat is not None else None
    if completions is None or not callable(getattr(completions, "create", None)):
        raise TypeError(
            "wrap_openai_llm: client must expose .chat.completions.create(...)"
        )
    original_create = completions.create

    @functools.wraps(original_create)
    def create(*args: Any, **kwargs: Any) -> Any:
        messages = kwargs.get("messages") or (args[0] if args else [])
        used_model = str(kwargs.get("model") or model or "stub")
        prompt = _join_openai_messages(messages)

        def _raw_call(marked_prompt: str) -> str:
            patched_messages = _patch_last_user_content(messages, marked_prompt, prompt)
            new_kwargs = dict(kwargs)
            new_kwargs["messages"] = patched_messages
            new_kwargs.setdefault("model", used_model)
            resp = original_create(**new_kwargs)
            return _openai_extract_response_text(resp)

        text = _route_through_run(
            prompt=prompt, model=used_model, raw_call=_raw_call
        )
        # Re-issue an SDK-shape response carrying the (possibly
        # marker-stripped, possibly redacted) text. We do NOT call the
        # original SDK twice — the call inside ``_raw_call`` already
        # happened; we just synthesise a shell with the final text.
        return _OpenAIChatCompletion(text, used_model)

    completions.create = create  # type: ignore[assignment]

    def invoke(prompt: str, *, model: str | None = None) -> str:
        used_model = str(model or "stub")
        return _route_through_run(
            prompt=prompt,
            model=used_model,
            raw_call=lambda marked: _openai_extract_response_text(
                original_create(
                    model=used_model,
                    messages=[{"role": "user", "content": marked}],
                )
            ),
        )

    return LLMShim(
        client=client, ecosystem=ecosystem, model=model, invoke=invoke,
        extra={"original_create": original_create},
    )


def _patch_last_user_content(
    messages: Sequence[Mapping[str, Any]],
    marked_prompt: str,
    original_joined: str,
) -> list[Mapping[str, Any]]:
    """Reflow ``marked_prompt`` (after marker injection) back into the
    last ``user``-role message so the underlying SDK still sees the
    structured ``messages=`` shape.

    We could not in general split ``marked_prompt`` back across roles,
    so we collapse the entire conversation into the last user message
    when the joined prompt has been modified. If the joined string is
    unchanged (no labelled spans were detected), we return the original
    messages untouched.
    """
    if marked_prompt == original_joined:
        return list(messages)
    out = [dict(m) for m in messages]
    user_idx = next(
        (i for i in range(len(out) - 1, -1, -1) if out[i].get("role") == "user"),
        None,
    )
    if user_idx is None:
        out.append({"role": "user", "content": marked_prompt})
    else:
        out[user_idx]["content"] = marked_prompt
    return out


# ---------------------------------------------------------------------
# Anthropic Messages shim
# ---------------------------------------------------------------------


class _AnthropicTextBlock:
    def __init__(self, text: str):
        self.type = "text"
        self.text = text

    def __getitem__(self, key: str) -> Any:
        return {"type": self.type, "text": self.text}[key]


class _AnthropicMessage:
    def __init__(self, content: str, model: str):
        self.id = "msg_flowwarden_stub"
        self.type = "message"
        self.role = "assistant"
        self.model = model
        self.content = [_AnthropicTextBlock(content)]
        self.stop_reason = "end_turn"

    def __getitem__(self, key: str) -> Any:
        if key == "content":
            return [{"type": b.type, "text": b.text} for b in self.content]
        return {
            "id": self.id, "type": self.type, "role": self.role,
            "model": self.model, "stop_reason": self.stop_reason,
        }[key]


def _anthropic_extract_response_text(resp: Any) -> str:
    if resp is None:
        return ""
    if isinstance(resp, str):
        return resp
    content = resp.get("content") if isinstance(resp, Mapping) else getattr(resp, "content", None)
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for block in content:
        if isinstance(block, Mapping):
            if block.get("type", "text") == "text":
                parts.append(str(block.get("text", "")))
        else:
            parts.append(str(getattr(block, "text", "") or ""))
    return "".join(parts)


def wrap_anthropic_llm(
    client: Any,
    *,
    model: str | None = None,
) -> LLMShim:
    """Wrap an Anthropic client so ``client.messages.create(...)`` routes
    through flowwarden when an :class:`AgentRun` is active.

    Mirrors the OpenAI shim. Outside an ``AgentRun`` the wrapped call
    is identical to the underlying SDK call.
    """
    if client is None:
        client = _StubAnthropicClient()

    messages_ns = getattr(client, "messages", None)
    if messages_ns is None or not callable(getattr(messages_ns, "create", None)):
        raise TypeError(
            "wrap_anthropic_llm: client must expose .messages.create(...)"
        )
    original_create = messages_ns.create

    @functools.wraps(original_create)
    def create(*args: Any, **kwargs: Any) -> Any:
        messages = kwargs.get("messages") or []
        system = kwargs.get("system")
        used_model = str(kwargs.get("model") or model or "stub")
        prompt = _join_anthropic_messages(system, messages)

        def _raw_call(marked_prompt: str) -> str:
            patched = _patch_last_user_content(messages, marked_prompt, prompt)
            new_kwargs = dict(kwargs)
            new_kwargs["messages"] = patched
            new_kwargs.setdefault("model", used_model)
            resp = original_create(**new_kwargs)
            return _anthropic_extract_response_text(resp)

        text = _route_through_run(
            prompt=prompt, model=used_model, raw_call=_raw_call
        )
        return _AnthropicMessage(text, used_model)

    messages_ns.create = create  # type: ignore[assignment]

    def invoke(prompt: str, *, model: str | None = None) -> str:
        used_model = str(model or "stub")
        return _route_through_run(
            prompt=prompt,
            model=used_model,
            raw_call=lambda marked: _anthropic_extract_response_text(
                original_create(
                    model=used_model,
                    messages=[{"role": "user", "content": marked}],
                )
            ),
        )

    return LLMShim(
        client=client, ecosystem="anthropic", model=model, invoke=invoke,
        extra={"original_create": original_create},
    )


# ---------------------------------------------------------------------
# AWS Bedrock Runtime shim
# ---------------------------------------------------------------------


def _bedrock_extract_prompt(body: Any) -> tuple[str, str]:
    """Return ``(prompt, body_shape)`` where ``body_shape`` is one of
    ``"anthropic"``, ``"messages"``, ``"completion"``, ``"text"``.

    Bedrock's ``invoke_model`` is shaped per-provider; we cover:
      * Anthropic-Claude-on-Bedrock:
          ``{"anthropic_version": "bedrock-2023-05-31",
             "messages": [...], "system": "...", "max_tokens": ...}``
      * Generic completion shape:
          ``{"prompt": "...", "max_tokens_to_sample": ...}``
      * Generic text shape:
          ``{"inputText": "...", ...}``  (Titan)
    """
    parsed: Any = body
    if isinstance(body, (bytes, bytearray)):
        parsed = json.loads(body.decode("utf-8"))
    elif isinstance(body, str):
        parsed = json.loads(body)
    if not isinstance(parsed, Mapping):
        return str(parsed), "text"
    if "messages" in parsed:
        return _join_anthropic_messages(parsed.get("system"), parsed["messages"]), "anthropic"
    if "prompt" in parsed:
        return str(parsed["prompt"]), "completion"
    if "inputText" in parsed:
        return str(parsed["inputText"]), "text"
    return json.dumps(parsed), "text"


def _bedrock_patch_body(body: Any, marked_prompt: str, original_prompt: str) -> Any:
    """Reinsert ``marked_prompt`` into the Bedrock request body."""
    if marked_prompt == original_prompt:
        return body
    parsed: Any = body
    is_bytes = isinstance(body, (bytes, bytearray))
    is_str = isinstance(body, str)
    if is_bytes:
        parsed = json.loads(bytes(body).decode("utf-8"))
    elif is_str:
        parsed = json.loads(body)
    if isinstance(parsed, Mapping):
        out = dict(parsed)
        if "messages" in out:
            patched = _patch_last_user_content(out["messages"], marked_prompt, original_prompt)
            out["messages"] = patched
        elif "prompt" in out:
            out["prompt"] = marked_prompt
        elif "inputText" in out:
            out["inputText"] = marked_prompt
        else:
            out["prompt"] = marked_prompt
    else:
        out = marked_prompt
    if is_bytes:
        return json.dumps(out).encode("utf-8")
    if is_str:
        return json.dumps(out)
    return out


def _bedrock_extract_response_text(raw_response: Any, body_shape: str) -> str:
    """Pull text out of a Bedrock ``invoke_model`` response. Bedrock
    returns ``{"body": <streaming-body or bytes>, ...}`` whose body is
    JSON whose shape matches the request shape.
    """
    body = raw_response
    if isinstance(raw_response, Mapping):
        body = raw_response.get("body", raw_response)
    if hasattr(body, "read"):
        body = body.read()
    if isinstance(body, (bytes, bytearray)):
        body = json.loads(bytes(body).decode("utf-8"))
    elif isinstance(body, str):
        try:
            body = json.loads(body)
        except json.JSONDecodeError:
            return body
    if not isinstance(body, Mapping):
        return str(body)
    if body_shape == "anthropic" or "content" in body:
        return _anthropic_extract_response_text(body)
    if "completion" in body:
        return str(body["completion"])
    if "outputText" in body:
        return str(body["outputText"])
    if "results" in body and body["results"]:
        first = body["results"][0]
        if isinstance(first, Mapping):
            return str(first.get("outputText", ""))
    return json.dumps(body)


def _bedrock_pack_response(text: str, body_shape: str) -> dict[str, Any]:
    """Synthesise a Bedrock-shape response carrying ``text``."""
    if body_shape == "anthropic":
        body_obj: Any = {
            "id": "msg_flowwarden_stub",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
        }
    elif body_shape == "completion":
        body_obj = {"completion": text, "stop_reason": "stop_sequence"}
    elif body_shape == "text":
        body_obj = {"results": [{"outputText": text}]}
    else:
        body_obj = {"outputText": text}
    return {
        "body": json.dumps(body_obj).encode("utf-8"),
        "contentType": "application/json",
    }


def wrap_bedrock_llm(
    client: Any,
    *,
    model_id: str | None = None,
) -> LLMShim:
    """Wrap an AWS Bedrock Runtime client so ``client.invoke_model(...)``
    routes through flowwarden.

    Supports the Anthropic-Claude-on-Bedrock JSON request shape and the
    generic ``{"prompt": ...}`` / ``{"inputText": ...}`` shapes.
    """
    if client is None:
        client = _StubBedrockClient()
    if not callable(getattr(client, "invoke_model", None)):
        raise TypeError("wrap_bedrock_llm: client must expose .invoke_model(...)")
    original_invoke = client.invoke_model

    @functools.wraps(original_invoke)
    def invoke_model(*args: Any, **kwargs: Any) -> Any:
        body = kwargs.get("body")
        used_model = str(kwargs.get("modelId") or model_id or "bedrock-stub")
        prompt, body_shape = _bedrock_extract_prompt(body)

        def _raw_call(marked_prompt: str) -> str:
            patched_body = _bedrock_patch_body(body, marked_prompt, prompt)
            new_kwargs = dict(kwargs)
            new_kwargs["body"] = patched_body
            new_kwargs.setdefault("modelId", used_model)
            raw_resp = original_invoke(**new_kwargs)
            return _bedrock_extract_response_text(raw_resp, body_shape)

        text = _route_through_run(
            prompt=prompt, model=used_model, raw_call=_raw_call
        )
        return _bedrock_pack_response(text, body_shape)

    client.invoke_model = invoke_model  # type: ignore[assignment]

    def invoke(prompt: str, *, model: str | None = None) -> str:
        used_model = str(model or model_id or "bedrock-stub")
        body = json.dumps(
            {"messages": [{"role": "user", "content": prompt}],
             "anthropic_version": "bedrock-2023-05-31"}
        ).encode("utf-8")

        def _raw(marked: str) -> str:
            patched = _bedrock_patch_body(body, marked, prompt)
            return _bedrock_extract_response_text(
                original_invoke(modelId=used_model, body=patched), "anthropic"
            )
        return _route_through_run(prompt=prompt, model=used_model, raw_call=_raw)

    return LLMShim(
        client=client, ecosystem="bedrock", model=model_id, invoke=invoke,
        extra={"original_invoke_model": original_invoke},
    )


# ---------------------------------------------------------------------
# vLLM shim — vLLM serves an OpenAI-compatible /v1/chat/completions
# endpoint, so the OpenAI shim works unchanged. We expose a named
# helper so the provenance graph records ``adapter_source="vllm"``.
# ---------------------------------------------------------------------


def wrap_vllm_llm(client: Any, *, model: str | None = None) -> LLMShim:
    """Wrap a vLLM (OpenAI-compatible) client. Identical wiring to
    :func:`wrap_openai_llm`, but the resulting ``LLMShim.ecosystem``
    is ``"vllm"`` so attestation and provenance carry the right
    provider tag.
    """
    return wrap_openai_llm(client, model=model, ecosystem="vllm")


# ---------------------------------------------------------------------
# Stubs — used when the user passes ``client=None``. They behave like
# the real SDKs' minimal ``create``/``invoke_model`` contract so tests
# and quick-start examples don't need the upstream package installed.
# ---------------------------------------------------------------------


class _StubOpenAIChatCompletions:
    def __init__(self, owner: "_StubOpenAIClient"):
        self._owner = owner

    def create(self, *, model: str = "stub", messages: Sequence[Mapping[str, Any]],
               **_: Any) -> _OpenAIChatCompletion:
        text = self._owner.responder(_join_openai_messages(messages))
        return _OpenAIChatCompletion(text, model)


class _StubOpenAIChat:
    def __init__(self, owner: "_StubOpenAIClient"):
        self.completions = _StubOpenAIChatCompletions(owner)


class _StubOpenAIClient:
    """Echoing OpenAI-shape client used when ``client=None``."""

    def __init__(self, responder: Callable[[str], str] | None = None):
        self.responder = responder or (lambda prompt: prompt)
        self.chat = _StubOpenAIChat(self)


class _StubAnthropicMessages:
    def __init__(self, owner: "_StubAnthropicClient"):
        self._owner = owner

    def create(self, *, model: str = "stub", system: str | None = None,
               messages: Sequence[Mapping[str, Any]], **_: Any) -> _AnthropicMessage:
        text = self._owner.responder(_join_anthropic_messages(system, messages))
        return _AnthropicMessage(text, model)


class _StubAnthropicClient:
    def __init__(self, responder: Callable[[str], str] | None = None):
        self.responder = responder or (lambda prompt: prompt)
        self.messages = _StubAnthropicMessages(self)


class _StubBedrockClient:
    """Echoing Bedrock-Runtime client used when ``client=None``."""

    def __init__(self, responder: Callable[[str], str] | None = None):
        self.responder = responder or (lambda prompt: prompt)

    def invoke_model(self, *, modelId: str = "bedrock-stub", body: Any, **_: Any) -> dict[str, Any]:
        prompt, body_shape = _bedrock_extract_prompt(body)
        text = self.responder(prompt)
        return _bedrock_pack_response(text, body_shape)


__all__ = [
    "LLMShim",
    "wrap_openai_llm",
    "wrap_anthropic_llm",
    "wrap_bedrock_llm",
    "wrap_vllm_llm",
]
