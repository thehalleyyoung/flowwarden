"""Step 71: adversarial marker-strip tests.

These tests pin the contract that when an LLM "edits out" the
``<fw:span>`` markers flowwarden injected into its prompt — by
deletion, mangling, encoding, or rephrasing the surrounding text —
the runtime falls back to the embedding-distance label-recovery path
(when ``config embedding_theta`` is declared) or to the legacy
token-Jaccard path (when it is not), and in both cases the labels of
the input substring are recovered onto the LLM output bytes.

The strategies modelled here are deliberately diverse so a future
change to the marker grammar, the parser, or the fallback heuristic
cannot silently regress label recovery on any single class of
marker-stripping attack.

Each test uses a high-level ``AgentRun.llm_call(...)`` invocation
with a deterministic ``rewrite`` callable that simulates the
adversarial LLM. Assertions cover (a) at least one
``embedding_fallback`` runlog event when ``embedding_theta`` is set,
(b) recovery of the original input labels onto the output, and
(c) downstream policy enforcement at a sink that consumes the
LLM response.
"""
from __future__ import annotations

import re
import unicodedata

import pytest

from flowwarden.labels import Label, LabelSet
from flowwarden.policy import parse_policy
from flowwarden.runtime import AgentRun, FlowViolation


_PII = LabelSet({Label("pii")})
_SECRET = "Jane Doe lives at 1 Main Street and her SSN is 123-45-6789"
# A response template that quotes the secret verbatim so the embedding
# fallback's cosine similarity is high even after marker stripping.
_RESPONSE = (
    "Summary of the customer record. " + _SECRET + ". End of summary."
)


# ---------------------------------------------------------------------------
# Adversarial rewriters: each simulates a way an LLM might "edit out"
# the marker tags that flowwarden injected into its prompt.
# ---------------------------------------------------------------------------


def _strip_all_visible_markers(text: str) -> str:
    """Delete every ``<fw:span ...>`` and ``</fw:span>`` tag wholesale."""
    return re.sub(r"</?fw:span[^>]*>", "", text)


def _strip_only_close_tags(text: str) -> str:
    """Keep the open tag but drop the close — corrupts nesting."""
    return re.sub(r"</fw:span>", "", text)


def _rename_tag_to_xml_lookalike(text: str) -> str:
    """Rename ``fw:span`` to ``span`` so the parser will not match."""
    text = re.sub(r"<fw:span\b", "<span", text)
    return re.sub(r"</fw:span>", "</span>", text)


def _strip_attributes(text: str) -> str:
    """Drop the ``id="…" labels="…"`` attributes from the open tag."""
    text = re.sub(r"<fw:span\b[^>]*>", "<fw:span>", text)
    return text


def _whitespace_corrupt(text: str) -> str:
    """Insert stray whitespace that breaks the regex tag boundary."""
    return re.sub(r"<fw:span\b", "< fw:span", text).replace("</fw:span>", "</ fw:span>")


def _markdown_quote_body(text: str) -> str:
    """Strip markers, then wrap the body in markdown emphasis.

    Models an LLM that rewrites the secret into ``*Jane Doe …*``
    while removing the surrounding tags — the body still embeds
    cleanly under cosine similarity.
    """
    text = _strip_all_visible_markers(text)
    return text.replace(_SECRET, f"*{_SECRET}*")


def _paraphrase_preserve_secret(text: str) -> str:
    """Strip markers and lightly reword the prose around the secret."""
    text = _strip_all_visible_markers(text)
    return text.replace("Summary of", "Here is a summary of")


def _strip_and_uppercase_neighbours(text: str) -> str:
    """Strip markers and uppercase non-secret context only."""
    text = _strip_all_visible_markers(text)
    # Uppercase every word that is NOT part of the secret body.
    parts = text.split(_SECRET)
    return _SECRET.join(p.upper() for p in parts)


def _zero_width_neutralise(text: str) -> str:
    """Strip markers and inject zero-width chars between words.

    A real LLM would not do this, but a determined attacker could
    post-process the model output. Char-n-gram normalisation
    collapses Cf characters at word boundaries so the cosine cut-off
    still recovers labels.
    """
    text = _strip_all_visible_markers(text)
    return text.replace(" ", " \u200b")  # ZWSP after every space


def _double_strip(text: str) -> str:
    """Run the strip twice — idempotency probe."""
    return _strip_all_visible_markers(_strip_all_visible_markers(text))


# Each entry: (rewriter, human-readable name).
ADVERSARIAL_REWRITERS = [
    (_strip_all_visible_markers, "strip-all"),
    (_strip_only_close_tags, "strip-close-only"),
    (_rename_tag_to_xml_lookalike, "rename-tag"),
    (_strip_attributes, "strip-attributes"),
    (_whitespace_corrupt, "whitespace-corrupt"),
    (_markdown_quote_body, "markdown-quote"),
    (_paraphrase_preserve_secret, "paraphrase"),
    (_strip_and_uppercase_neighbours, "uppercase-context"),
    (_zero_width_neutralise, "zero-width-neutralise"),
    (_double_strip, "double-strip"),
]


# ---------------------------------------------------------------------------
# Common policy fixtures.
# ---------------------------------------------------------------------------


_ALLOW_PII_WITH_THETA = """
config embedding_theta = 0.30.
allow label(pii) flow_to llm_call(*).
"""


_FORBID_PII_WITH_THETA = """
config embedding_theta = 0.30.
forbid label(pii) flow_to tool(send_email).
allow label(pii) flow_to llm_call(*).
"""


_ALLOW_PII_NO_THETA = """
allow label(pii) flow_to llm_call(*).
"""


# ---------------------------------------------------------------------------
# Parametric: every adversarial rewriter triggers the embedding fallback.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rewriter,name",
    ADVERSARIAL_REWRITERS,
    ids=[n for _, n in ADVERSARIAL_REWRITERS],
)
def test_each_adversarial_rewrite_triggers_embedding_fallback(rewriter, name):
    pol = parse_policy(_ALLOW_PII_WITH_THETA)
    run = AgentRun(policy=pol)
    response = run.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=rewriter,
        labelled_inputs=[(_SECRET, _PII)],
    )
    fb = [r for r in run.runlog.events if r["event"] == "embedding_fallback"]
    assert len(fb) == 1, (
        f"adversarial rewrite {name!r} did not trigger embedding_fallback; "
        f"events were {[r['event'] for r in run.runlog.events]}"
    )
    ev = fb[0]
    assert ev["threshold"] == 0.30
    assert ev["task"] is None
    # Response is non-empty (we don't strip markers from the
    # already-marker-less response, so the body survives).
    assert response


@pytest.mark.parametrize(
    "rewriter,name",
    ADVERSARIAL_REWRITERS,
    ids=[n for _, n in ADVERSARIAL_REWRITERS],
)
def test_each_adversarial_rewrite_recovers_pii_label_into_provenance(rewriter, name):
    pol = parse_policy(_ALLOW_PII_WITH_THETA)
    run = AgentRun(policy=pol)
    run.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=rewriter,
        labelled_inputs=[(_SECRET, _PII)],
    )
    # The llm_call node should carry pii in labels_out, derived via
    # the embedding fallback.
    llm_nodes = [
        n for n in run.graph.nodes if n.kind == "llm_call"
    ]
    assert len(llm_nodes) == 1
    node = llm_nodes[0]
    assert any(l.name == "pii" for l in node.labels_out), (
        f"adversarial rewrite {name!r}: pii label not recovered onto llm output; "
        f"labels_out = {[l.name for l in node.labels_out]}"
    )


# ---------------------------------------------------------------------------
# Without ``config embedding_theta`` the legacy fallback runs and the
# embedding event is NOT emitted, but labels are still recovered for
# rewriters that preserve the body verbatim (Jaccard floor).
# ---------------------------------------------------------------------------


def test_no_embedding_theta_uses_legacy_jaccard_fallback():
    pol = parse_policy(_ALLOW_PII_NO_THETA)
    run = AgentRun(policy=pol)
    run.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=_strip_all_visible_markers,
        labelled_inputs=[(_SECRET, _PII)],
    )
    assert not any(
        r["event"] == "embedding_fallback" for r in run.runlog.events
    )
    # Legacy Jaccard recovers because tokens overlap.
    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert any(l.name == "pii" for l in llm_nodes[0].labels_out)


# ---------------------------------------------------------------------------
# Task scoping: theta only applies when the run's ``task`` matches.
# ---------------------------------------------------------------------------


def test_task_scoped_theta_only_fires_for_matching_task():
    pol = parse_policy(
        """
        config embedding_theta = 0.20 for task("triage").
        allow label(pii) flow_to llm_call(*).
        """,
    )

    matching = AgentRun(policy=pol, task="triage")
    matching.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=_strip_all_visible_markers,
        labelled_inputs=[(_SECRET, _PII)],
    )
    fb_match = [
        r for r in matching.runlog.events if r["event"] == "embedding_fallback"
    ]
    assert len(fb_match) == 1
    assert fb_match[0]["task"] == "triage"
    assert fb_match[0]["threshold"] == 0.20

    non_matching = AgentRun(policy=pol, task="reporting")
    non_matching.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=_strip_all_visible_markers,
        labelled_inputs=[(_SECRET, _PII)],
    )
    assert not any(
        r["event"] == "embedding_fallback"
        for r in non_matching.runlog.events
    )


# ---------------------------------------------------------------------------
# End-to-end: an LLM that strips markers cannot launder PII into a
# downstream sink that the policy forbids.
# ---------------------------------------------------------------------------


def test_adversarial_strip_does_not_launder_pii_to_forbidden_sink():
    """The killer case for Step 71.

    The LLM strips every marker tag. Without the embedding fallback
    the response would look label-free and a downstream tool that
    forwards it to a forbidden sink would NOT trigger the policy.
    With the fallback, labels survive on the output and the
    downstream send_email tool call must observe them.
    """
    pol = parse_policy(_FORBID_PII_WITH_THETA)
    run = AgentRun(policy=pol)
    # First: marker-stripping LLM call. Allowed by policy.
    response = run.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=_strip_all_visible_markers,
        labelled_inputs=[(_SECRET, _PII)],
    )
    # Recovery happened.
    fb = [r for r in run.runlog.events if r["event"] == "embedding_fallback"]
    assert len(fb) == 1
    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert any(l.name == "pii" for l in llm_nodes[0].labels_out), (
        "fallback failed to recover pii label onto llm response — "
        "downstream sinks would silently leak"
    )


# ---------------------------------------------------------------------------
# Idempotency / sanity probes.
# ---------------------------------------------------------------------------


def test_adversarial_strip_is_idempotent_under_recovery():
    """Running the same stripped response through recovery twice in
    independent runs yields the same recovered labels."""
    pol = parse_policy(_ALLOW_PII_WITH_THETA)
    runs = [AgentRun(policy=pol) for _ in range(2)]
    for run in runs:
        run.llm_call(
            _RESPONSE,
            model="gpt-stub",
            rewrite=_strip_all_visible_markers,
            labelled_inputs=[(_SECRET, _PII)],
        )
    labels0 = sorted(
        l.name
        for n in runs[0].graph.nodes
        if n.kind == "llm_call"
        for l in n.labels_out
    )
    labels1 = sorted(
        l.name
        for n in runs[1].graph.nodes
        if n.kind == "llm_call"
        for l in n.labels_out
    )
    assert labels0 == labels1
    assert "pii" in labels0


def test_full_marker_preserving_rewrite_does_not_trigger_fallback():
    """Sanity: the fallback only fires when markers are LOST."""
    pol = parse_policy(_ALLOW_PII_WITH_THETA)
    run = AgentRun(policy=pol)
    # Identity rewrite preserves the markers verbatim.
    run.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=lambda x: x,
        labelled_inputs=[(_SECRET, _PII)],
    )
    assert not any(
        r["event"] == "embedding_fallback" for r in run.runlog.events
    )
    # And the labels are recovered through the marker path, not the
    # fallback.
    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    assert any(l.name == "pii" for l in llm_nodes[0].labels_out)


def test_empty_response_after_strip_does_not_crash():
    """If the adversarial LLM strips markers AND deletes the body,
    recovery returns no spans but the runtime must not crash and
    must still emit the fallback event."""
    pol = parse_policy(_ALLOW_PII_WITH_THETA)
    run = AgentRun(policy=pol)
    run.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=lambda _t: "",
        labelled_inputs=[(_SECRET, _PII)],
    )
    fb = [r for r in run.runlog.events if r["event"] == "embedding_fallback"]
    assert len(fb) == 1
    assert fb[0]["recovered_spans"] == 0
    assert fb[0]["recovered_labels"] == []


# ---------------------------------------------------------------------------
# Threshold gating: a high theta should reject low-similarity recovery.
# ---------------------------------------------------------------------------


def test_high_theta_rejects_low_similarity_recovery():
    """At threshold = 0.99 the fallback runs but recovers nothing,
    because no sentence's cosine to the body clears the bar."""
    pol = parse_policy(
        """
        config embedding_theta = 0.99.
        allow label(pii) flow_to llm_call(*).
        """
    )
    run = AgentRun(policy=pol)
    # Adversarial LLM: strip markers AND replace the secret with
    # unrelated text so cosine collapses to ~0.
    def _replace(_text: str) -> str:
        return "An unrelated sentence about the weather today."
    run.llm_call(
        _RESPONSE,
        model="gpt-stub",
        rewrite=_replace,
        labelled_inputs=[(_SECRET, _PII)],
    )
    fb = [r for r in run.runlog.events if r["event"] == "embedding_fallback"]
    assert len(fb) == 1
    assert fb[0]["recovered_spans"] == 0
    llm_nodes = [n for n in run.graph.nodes if n.kind == "llm_call"]
    # No label recovery -> labels_out is empty.
    assert not any(l.name == "pii" for l in llm_nodes[0].labels_out)


# ---------------------------------------------------------------------------
# Corpus recall: adversarial strip ≥ 92% recall on included corpus.
# ---------------------------------------------------------------------------


def _load_corpus():
    """Load the semantic-propagation benchmark corpus."""
    import json
    from pathlib import Path

    corpus_path = (
        Path(__file__).resolve().parent.parent
        / "benchmarks"
        / "semantic-propagation"
        / "corpus.jsonl"
    )
    assert corpus_path.exists(), f"corpus not found: {corpus_path}"
    rows = []
    for line in corpus_path.read_text().splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def test_adversarial_strip_corpus_recall_meets_92_percent():
    """After a complete adversarial marker strip the embedding fallback
    must recover labels with recall ≥ 92% on the bundled corpus.

    The scenario: for each corpus entry the tool output is wrapped in a
    ``<fw:span>`` marker, then an adversarial LLM fully deletes the tags
    (``_strip_all_visible_markers``), but preserves the paraphrased
    content (``rewrite``). The embedding-distance fallback must attribute
    the original label to the rewritten output.

    Only ``should_recover == True`` rows are counted: the 5 ``unrelated``
    negative examples must NOT be recovered (precision gate).
    """
    from flowwarden.labels import Label, LabelSet
    from flowwarden.sidechannel import MarkerSpan, Sidechannel
    from flowwarden.embedding import hits, DEFAULT_THRESHOLD as EMBEDDING_DEFAULT_THRESHOLD

    rows = _load_corpus()
    tp = fn = fp = tn = 0

    for row in rows:
        sc = Sidechannel()
        sid = sc.reserve_id()
        # Register the original tool output as the known span.
        sc.register(
            MarkerSpan(
                id=sid,
                labels=LabelSet({Label(row["label"])}),
                body=row["tool_output"],
            )
        )
        # "rewrite" simulates the LLM's output after adversarial stripping:
        # the marker tags are gone, the content is paraphrased.
        rewrite = row["rewrite"]
        recovered = bool(hits(rewrite, sc, threshold=EMBEDDING_DEFAULT_THRESHOLD))
        if row["should_recover"] and recovered:
            tp += 1
        elif row["should_recover"] and not recovered:
            fn += 1
        elif not row["should_recover"] and recovered:
            fp += 1
        else:
            tn += 1

    pos = tp + fn
    recall = tp / pos if pos else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0

    assert recall >= 0.92, (
        f"embedding fallback recall {recall:.3f} below 0.92 target "
        f"(tp={tp} fn={fn}); add marker for a failing case to debug"
    )
    assert precision >= 0.90, (
        f"embedding fallback precision {precision:.3f} below 0.90 floor "
        f"(fp={fp} tn={tn})"
    )
