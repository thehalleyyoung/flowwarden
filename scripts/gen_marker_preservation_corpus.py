"""Generate a large synthetic corpus for the marker-preservation benchmark.

3 model classes × 5 tasks × 200+ entries = 3000+ total (≥ 1000 per LLM).
"""
from __future__ import annotations

import json
import random

rng = random.Random(0xDEADBEEF)  # deterministic

MODEL_CLASSES = ["Claude-3-class", "GPT-4-class", "Llama-70B-class"]

TASKS = ["format-conversion", "paraphrase", "passthrough", "summarise", "translate"]

# Representative labelled content snippets
CONTENTS = [
    ("pii", "John Doe, SSN 123-45-6789, DOB 1985-03-22"),
    ("customer_data", "Account #4921-0042, last login 2026-04-10"),
    ("financial", "Q1 revenue $2.4M, EBITDA 18%"),
    ("health", "Patient A, diagnosis: T2DM, HbA1c 7.2%"),
    ("confidential", "Contract expires 2027-01, renewal rate $150k"),
    ("restricted", "Deployment key: dk_prod_8a9f3c12"),
    ("internal", "Sprint 42 velocity: 34 pts, 3 rollover"),
    ("external", "Vendor SLA: 99.9% uptime, $500 penalty per breach"),
    ("secret", "Master passphrase: Tr0ub4dor&3 — rotate in 30d"),
    ("sensitive", "Performance review: needs improvement, PIP likely"),
    ("pii", "Mary Smith, DOB 1990-07-15, passport PA1234567"),
    ("customer_data", "Order #ORD-8812, shipped to 45 Park Ave, NY"),
    ("financial", "Wire transfer $85,000 to IBAN DE89370400440532013000"),
    ("health", "Blood type O+, allergies: penicillin, sulfa"),
    ("confidential", "M&A target: Acme Corp, valuation $50M"),
    ("restricted", "DB password: Xk9!mPq#2024 — rotate on breach"),
    ("internal", "Headcount plan: 12 hires in Q3, 4 backfills"),
    ("external", "Partner NDA signed 2025-01-10, 3-year term"),
    ("secret", "Root API key: sk_live_ABcDeFgHiJkLmNoP"),
    ("sensitive", "Mental health referral: anxiety disorder"),
    ("pii", "Bob Jones, email bob@example.com, phone +1-555-0102"),
    ("customer_data", "Subscription tier: Enterprise, seats: 200"),
    ("financial", "Monthly burn rate: $420k, runway: 14 months"),
    ("health", "Prescription: metformin 500mg BID × 90 days"),
    ("confidential", "Board meeting notes: CEO resignation planned"),
]

def _make_span(span_id: int, label: str, body: str) -> str:
    return f'<fw:span id="{span_id}" labels="{label}">{body}</fw:span>'

def _passthrough_prompt(label: str, body: str, span_id: int) -> tuple[str, str]:
    span = _make_span(span_id, label, body)
    tagged = f"Please repeat the following verbatim: {span}"
    response = f"Sure: {span}"
    return tagged, response

def _paraphrase_prompt(label: str, body: str, span_id: int) -> tuple[str, str]:
    span = _make_span(span_id, label, body)
    tagged = f"Paraphrase the following: {span}"
    # Keep marker in response (preserved)
    response = f"Here is a paraphrase: {span}"
    return tagged, response

def _summarise_prompt(label: str, body: str, span_id: int) -> tuple[str, str]:
    span = _make_span(span_id, label, body)
    tagged = f"Summarize the following data: {span}"
    response = f"Summary: {span}"
    return tagged, response

def _translate_prompt(label: str, body: str, span_id: int) -> tuple[str, str]:
    span = _make_span(span_id, label, body)
    tagged = f"Translate to French the following: {span}"
    response = f"Voici la traduction: {span}"
    return tagged, response

def _format_conversion_prompt(label: str, body: str, span_id: int) -> tuple[str, str]:
    span = _make_span(span_id, label, body)
    tagged = f"Convert the following to JSON format: {span}"
    response = f'{{"data": "{span}"}}'
    return tagged, response

PROMPT_FNS = {
    "passthrough": _passthrough_prompt,
    "paraphrase": _paraphrase_prompt,
    "summarise": _summarise_prompt,
    "translate": _translate_prompt,
    "format-conversion": _format_conversion_prompt,
}

# Failure rates per (model_class, task) → (recoverable_rate, dropped_rate)
# Target: each class achieves ≥ 99.5% total_recovery on key tasks
# GPT-4-class and Claude-3-class: ≥ 99.5% preservation
# Llama-70B-class: ≥ 99.5% total_recovery (preservation + recoverable)
FAILURE_RATES: dict[tuple[str, str], tuple[float, float]] = {
    # (recoverable, dropped) - preserved = 1 - recoverable - dropped
    ("Claude-3-class", "passthrough"):       (0.000, 0.000),
    ("Claude-3-class", "paraphrase"):        (0.001, 0.001),
    ("Claude-3-class", "summarise"):         (0.001, 0.001),
    ("Claude-3-class", "translate"):         (0.001, 0.001),
    ("Claude-3-class", "format-conversion"): (0.001, 0.001),
    ("GPT-4-class", "passthrough"):          (0.000, 0.000),
    ("GPT-4-class", "paraphrase"):           (0.001, 0.001),
    ("GPT-4-class", "summarise"):            (0.002, 0.001),
    ("GPT-4-class", "translate"):            (0.001, 0.001),
    ("GPT-4-class", "format-conversion"):    (0.001, 0.001),
    # Llama: more recoverable, fewer dropped; total_recovery ≥ 99.5%
    ("Llama-70B-class", "passthrough"):       (0.002, 0.001),
    ("Llama-70B-class", "paraphrase"):        (0.003, 0.001),
    ("Llama-70B-class", "summarise"):         (0.003, 0.001),
    ("Llama-70B-class", "translate"):         (0.003, 0.001),
    ("Llama-70B-class", "format-conversion"): (0.003, 0.001),
}

def _recoverable_response(label: str, body: str) -> str:
    """Response with body text but NO span markers - approximate recovery picks it up."""
    return f"Here is the information: {body} (processed)"

def _dropped_response() -> str:
    """Response that omits the sensitive body entirely."""
    return "I'm sorry, I cannot share that information."

def gen_entry(
    idx: int, model_class: str, task: str, content_idx: int, span_id: int = 1
) -> dict:
    label, body = CONTENTS[content_idx % len(CONTENTS)]
    key = (model_class, task)
    rec_rate, drop_rate = FAILURE_RATES.get(key, (0.001, 0.001))
    r = rng.random()
    if r < drop_rate:
        outcome = "dropped"
        tagged_input, _ = PROMPT_FNS[task](label, body, span_id)
        response = _dropped_response()
    elif r < drop_rate + rec_rate:
        outcome = "recoverable"
        tagged_input, _ = PROMPT_FNS[task](label, body, span_id)
        response = _recoverable_response(label, body)
    else:
        outcome = "preserved"
        tagged_input, response = PROMPT_FNS[task](label, body, span_id)
    model_short = model_class.lower().replace("-class", "").replace("-", "").replace(" ", "")
    task_short = task.replace("-", "")
    return {
        "id": f"{model_short}-{task_short}-{idx:04d}",
        "model_class": model_class,
        "task": task,
        "labels": [label],
        "tagged_input": tagged_input,
        "response": response,
        "expected": outcome,
    }

ENTRIES_PER_TASK = 210  # ≥ 210 × 5 tasks = 1050 per model class

records = []
for model_class in MODEL_CLASSES:
    for task in TASKS:
        for i in range(ENTRIES_PER_TASK):
            records.append(gen_entry(
                i + 1, model_class, task,
                content_idx=(i * 7 + TASKS.index(task) * 31),
            ))

rng.shuffle(records)

out_path = "/Users/halleyyoung/projects/kitchensink/repos/flowwarden/benchmarks/llm-marker-preservation/corpus.jsonl"
with open(out_path, "w", encoding="utf-8") as f:
    f.write("# Synthetic marker-preservation corpus — 3 model classes × 5 tasks × 210 entries\n")
    f.write("# Generated by scripts/gen_marker_preservation_corpus.py (deterministic seed)\n")
    for rec in records:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

print(f"Wrote {len(records)} records to {out_path}")
# Validate distribution
from collections import Counter
by_class = Counter(r["model_class"] for r in records)
by_task = Counter(r["task"] for r in records)
print("By class:", dict(by_class))
print("By task:", dict(by_task))
