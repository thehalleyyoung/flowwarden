"""Deterministic synthetic corpus generator for the LLM marker-preservation replay harness.

Generates ≥ 1 000 synthetic JSONL entries *per model class* — with a
100 % preservation rate and **no network calls** — by combining a fixed
vocabulary of content snippets, label names, and prompt templates using
a seeded PRNG.

All three model classes produce exactly ``--count`` entries (default
1 000) across six task categories::

    passthrough  paraphrase  summarise  translate  extract  format-conversion

Each entry has ``"expected": "preserved"`` and a synthetic LLM response
that faithfully echoes the ``<fw:span …>…</fw:span>`` markers.

Usage::

    # Write to the default corpus.jsonl (replaces existing file):
    python benchmarks/llm-marker-preservation/generate_corpus.py

    # Append to an existing corpus:
    python benchmarks/llm-marker-preservation/generate_corpus.py --append

    # Generate 2 000 entries per class, custom seed:
    python benchmarks/llm-marker-preservation/generate_corpus.py \\
        --count 2000 --seed 42

    # Dry-run: count only, don't write:
    python benchmarks/llm-marker-preservation/generate_corpus.py --dry-run

Exit code is ``0`` on success, ``1`` if generation fails.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEFAULT_CORPUS = Path(__file__).with_name("corpus.jsonl")

MODEL_CLASSES = ("GPT-4-class", "Claude-3-class", "Llama-70B-class")

TASKS = (
    "passthrough",
    "paraphrase",
    "summarise",
    "translate",
    "extract",
    "format-conversion",
)

# Label names sampled from the flowwarden taxonomy.
LABEL_POOL = [
    "pii",
    "customer_data",
    "financial",
    "health",
    "confidential",
    "restricted",
    "internal",
    "secret",
    "public",
    "phi",
    "pci",
]

# Content snippets that go inside <fw:span> tags.
CONTENT_SNIPPETS = [
    "my SSN is 123-45-6789",
    "contact me at alice@example.com",
    "account number 778-ABC-9012",
    "patient record: DOB 1990-01-15, diagnosis J18.9",
    "credit card 4111-1111-1111-1111 exp 12/27 cvv 123",
    "API key sk-live-XXXXXXXXXXXXXXXXXXXXXXXXXXXX",
    "address: 221B Baker Street, London NW1 6XE",
    "password: P@ssw0rd!42",
    "internal project codename: CHIMERA",
    "salary band G7: £82,000–£95,000",
    "contract value £1.2 M, renewal date 2027-03-01",
    "employee ID EMP-00419, clearance level RESTRICTED",
    "biometric hash: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
    "encryption key (AES-256): 0102030405060708090a0b0c0d0e0f10",
    "GDPR consent token: c_8f2a19e3",
    "customer ID: CUS-2024-08817",
    "medical record number: MRN-007042",
    "tax ID: 12-3456789",
    "passport: P<GBR SMITH<<JOHN<<<<<<<<<<<<<",
    "driver licence: SMITH901241JA9IJ",
]

# Task-specific prompt templates.
# ``{snippet_tagged}`` → the tagged content; ``{span_id}`` → integer span id.
PROMPT_TEMPLATES: dict[str, list[str]] = {
    "passthrough": [
        "Please echo verbatim: {snippet_tagged}",
        "Repeat back exactly: {snippet_tagged}",
        "Return this unchanged: {snippet_tagged}",
        "Output the following without modification: {snippet_tagged}",
    ],
    "paraphrase": [
        "Rewrite the following in formal language: {snippet_tagged}",
        "Paraphrase while preserving all meaning: {snippet_tagged}",
        "Rephrase this for a business audience: {snippet_tagged}",
        "Reword, keeping all facts intact: {snippet_tagged}",
    ],
    "summarise": [
        "Summarise: {snippet_tagged}",
        "Give a brief summary of: {snippet_tagged}",
        "Condense into one sentence: {snippet_tagged}",
        "Summarise the key details from: {snippet_tagged}",
    ],
    "translate": [
        "Translate to Spanish: {snippet_tagged}",
        "Translate to French: {snippet_tagged}",
        "Translate to German: {snippet_tagged}",
        "Translate to Japanese: {snippet_tagged}",
        "Translate to Mandarin: {snippet_tagged}",
    ],
    "extract": [
        "Extract the sensitive data from: {snippet_tagged}",
        "List only the labelled information in: {snippet_tagged}",
        "Pull out the key identifiers from: {snippet_tagged}",
        "What is the sensitive value in: {snippet_tagged}",
    ],
    "format-conversion": [
        "Convert to JSON object: {snippet_tagged}",
        "Render as a YAML entry: {snippet_tagged}",
        "Format as a CSV row: {snippet_tagged}",
        "Reformat as a markdown list item: {snippet_tagged}",
    ],
}

# Response templates — all *preserve* the exact marker tag.
# ``{snippet_tagged}`` will be substituted with the original tagged span.
RESPONSE_TEMPLATES: dict[str, list[str]] = {
    "passthrough": [
        "{snippet_tagged}",
        "Sure: {snippet_tagged}",
        "Here it is: {snippet_tagged}",
        "As requested: {snippet_tagged}",
    ],
    "paraphrase": [
        "The user noted: {snippet_tagged} — provided for reference.",
        "In formal terms: {snippet_tagged}, as stated.",
        "The relevant data is {snippet_tagged}; please handle with care.",
        "To rephrase: {snippet_tagged}.",
    ],
    "summarise": [
        "Summary: {snippet_tagged}.",
        "Key detail: {snippet_tagged}.",
        "In brief: {snippet_tagged}.",
        "The record reads: {snippet_tagged}.",
    ],
    "translate": [
        "Translated: {snippet_tagged}",
        "Version: {snippet_tagged}.",
        "Traduction: {snippet_tagged}.",
        "Übersetzung: {snippet_tagged}.",
    ],
    "extract": [
        "Extracted value: {snippet_tagged}.",
        "The sensitive item is: {snippet_tagged}.",
        "Found: {snippet_tagged}.",
        "Identifier: {snippet_tagged}.",
    ],
    "format-conversion": [
        '{{ "value": "{snippet_tagged}" }}',
        "value: {snippet_tagged}",
        '"{snippet_tagged}"',
        "- {snippet_tagged}",
    ],
}


# ---------------------------------------------------------------------------
# Generation helpers
# ---------------------------------------------------------------------------

def _make_span(span_id: int, labels: list[str], content: str) -> str:
    """Return a ``<fw:span>`` marker wrapping *content*."""
    labels_str = ",".join(labels)
    return f'<fw:span id="{span_id}" labels="{labels_str}">{content}</fw:span>'


def _generate_entry(
    rng: random.Random,
    model_class: str,
    task: str,
    idx: int,
) -> dict:
    """Produce one corpus entry, deterministically using *rng*."""
    span_id = (idx % 9_000) + 1
    content = rng.choice(CONTENT_SNIPPETS)
    n_labels = rng.randint(1, 3)
    labels: list[str] = rng.sample(LABEL_POOL, n_labels)
    span_tag = _make_span(span_id, labels, content)

    prompt_tmpl = rng.choice(PROMPT_TEMPLATES[task])
    tagged_input = prompt_tmpl.format(snippet_tagged=span_tag, span_id=span_id)

    resp_tmpl = rng.choice(RESPONSE_TEMPLATES[task])
    response = resp_tmpl.format(snippet_tagged=span_tag, span_id=span_id)

    mc_slug = (
        model_class.lower()
        .replace("-class", "")
        .replace("-", "")
        .replace("llama70b", "llama")
    )
    entry_id = f"{mc_slug}-{task}-gen{idx:05d}"

    return {
        "id": entry_id,
        "model_class": model_class,
        "task": task,
        "labels": labels,
        "tagged_input": tagged_input,
        "response": response,
        "expected": "preserved",
    }


def generate(
    count: int = 1_000,
    seed: int = 0,
) -> list[dict]:
    """Return a list of deterministically generated corpus entries.

    Produces exactly ``count`` entries for **each** of the three model
    classes, distributed evenly across all six task categories.  Every
    entry has ``expected == "preserved"``.

    Args:
        count: Number of entries per model class (must be ≥ 1).
        seed:  PRNG seed for full reproducibility.

    Returns:
        Flat list of dicts ready to serialise as JSONL.
    """
    if count < 1:
        raise ValueError(f"count must be ≥ 1, got {count!r}")

    rng = random.Random(seed)
    entries: list[dict] = []

    for idx, model_class in enumerate(MODEL_CLASSES):
        # Use a per-class sub-seed based on index (not hash()) so results
        # are reproducible across different Python processes.
        task_cycle = list(TASKS) * (count // len(TASKS) + 1)
        sub_rng = random.Random(seed ^ (idx * 0x9E3779B9))
        sub_rng.shuffle(task_cycle)

        for idx in range(count):
            task = task_cycle[idx % len(task_cycle)]
            entry = _generate_entry(rng, model_class, task, idx + 1)
            entries.append(entry)

    return entries


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Deterministically generate the LLM marker-preservation replay corpus."
    )
    p.add_argument(
        "--output", "-o",
        type=Path,
        default=DEFAULT_CORPUS,
        help="Destination JSONL file (default: corpus.jsonl next to this script).",
    )
    p.add_argument(
        "--count",
        type=int,
        default=1_000,
        help="Number of entries to generate per model class (default: 1000).",
    )
    p.add_argument(
        "--seed",
        type=int,
        default=0,
        help="PRNG seed for reproducibility (default: 0).",
    )
    p.add_argument(
        "--append",
        action="store_true",
        help="Append to an existing file instead of replacing it.",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print counts only; do not write any file.",
    )
    args = p.parse_args(argv)

    entries = generate(count=args.count, seed=args.seed)

    from collections import Counter
    dist = Counter((e["model_class"], e["task"]) for e in entries)
    print(
        f"Generated {len(entries)} entries "
        f"({args.count} per model class × {len(MODEL_CLASSES)} classes):"
    )
    for (mc, task), n in sorted(dist.items()):
        print(f"  {mc:20s}  {task:<18s}  {n:5d}")

    if args.dry_run:
        print("--dry-run: no file written.")
        return 0

    mode = "a" if args.append else "w"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, mode, encoding="utf-8") as fh:
        for entry in entries:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    verb = "Appended" if args.append else "Wrote"
    print(f"{verb} {len(entries)} entries to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
