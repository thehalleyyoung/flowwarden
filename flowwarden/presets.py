"""Bundled policy presets — OWASP LLM Top 10 (2025) plus regulatory
frameworks (HIPAA, GDPR, PCI-DSS, EU AI Act, NIST AI RMF).

Originally OWASP-only, this module now exposes a unified
``RegulatoryFramework`` taxonomy. Every preset (OWASP entry or
otherwise) belongs to exactly one framework; preset lookup, loading,
and bundling go through the framework abstraction. The legacy
OWASP-only API (``OWASP_LLM_TOP10``, ``list_presets``, ``preset_info``,
``preset_path``, ``load_preset``, ``load_owasp_top10_bundle``) is
preserved verbatim as a view over the unified registry — every
existing call site continues to work without modification.

Public API:

    list_frameworks()                              -> list[str]
    get_framework(fw)                              -> RegulatoryFramework
    list_presets(framework=None)                   -> list[str]
    preset_info(name)                              -> PresetInfo
    preset_path(name)                              -> Path
    load_preset(name)                              -> Policy
    load_framework_bundle(framework)               -> Policy
    load_combined_bundle(*entries)                 -> Policy
    filter_presets(framework=, severity=, tags=)   -> list[PresetInfo]
    load_owasp_top10_bundle(only=None)             -> Policy   (legacy)
    OWASP_LLM_TOP10                                -> dict[str, PresetInfo] (legacy)
    FRAMEWORKS                                     -> dict[str, RegulatoryFramework]
    PRESETS                                        -> dict[str, PresetInfo]
        (keys are qualified ids, e.g. "OWASP_LLM_TOP10:LLM01",
         "HIPAA:tech_safeguards")

Naming conventions (resolution order applied by ``_normalise``):

* ``"all" / "owasp" / "owasp_top10" / "bundle"`` -> the OWASP bundle.
* Framework id alone (case-insensitive: ``"HIPAA"``, ``"hipaa"``,
  ``"gdpr"``, ``"eu_ai_act"``, ``"NIST_AI_RMF"``, ...) -> framework
  bundle.
* OWASP short id (``"LLM01"``, ``"llm01"``, ``"LLM01:2025"``) -> the
  individual OWASP preset (legacy spelling).
* Qualified id (``"HIPAA:tech_safeguards"``,
  ``"OWASP_LLM_TOP10:LLM01"``) -> the individual preset.

Every preset is also discoverable via ``filter_presets`` by
framework, severity (``critical|high|medium``), or tags (``("phi",
"external_sink", ...)``).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .policy import Policy, parse_policy

_POLICIES_ROOT = Path(__file__).resolve().parent / "policies"


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RegulatoryFramework:
    """A regulatory or industry-standard framework. Each framework owns a
    subdirectory under ``flowwarden/policies/`` and one or more
    :class:`PresetInfo` entries."""

    id: str             # canonical id, e.g. "OWASP_LLM_TOP10", "HIPAA"
    title: str          # human-readable
    short: str          # lowercase short alias, e.g. "owasp", "hipaa"
    citation: str       # canonical citation / spec URL
    presets_dir: str    # subdir under flowwarden/policies/

    @property
    def path(self) -> Path:
        return _POLICIES_ROOT / self.presets_dir


@dataclass(frozen=True)
class PresetInfo:
    """Metadata for a single bundled preset."""

    id: str                                # short id within framework
    title: str
    summary: str
    filename: str
    framework: str = "OWASP_LLM_TOP10"     # FK to RegulatoryFramework.id
    severity: str = "high"                 # "critical" | "high" | "medium"
    tags: tuple[str, ...] = ()
    citation: str = ""                     # optional override

    @property
    def qualified_id(self) -> str:
        return f"{self.framework}:{self.id}"

    @property
    def path(self) -> Path:
        fw = FRAMEWORKS[self.framework]
        return fw.path / self.filename

    @property
    def effective_citation(self) -> str:
        if self.citation:
            return self.citation
        return FRAMEWORKS[self.framework].citation


# ---------------------------------------------------------------------------
# Framework registry
# ---------------------------------------------------------------------------


FRAMEWORKS: dict[str, RegulatoryFramework] = {
    "OWASP_LLM_TOP10": RegulatoryFramework(
        id="OWASP_LLM_TOP10",
        title="OWASP LLM Top 10 (2025)",
        short="owasp",
        citation="https://genai.owasp.org/llm-top-10/",
        presets_dir="owasp_llm_top10",
    ),
    "HIPAA": RegulatoryFramework(
        id="HIPAA",
        title="HIPAA Security Rule",
        short="hipaa",
        citation="45 CFR §164.302–318",
        presets_dir="hipaa",
    ),
    "GDPR": RegulatoryFramework(
        id="GDPR",
        title="EU General Data Protection Regulation",
        short="gdpr",
        citation="Regulation (EU) 2016/679",
        presets_dir="gdpr",
    ),
    "PCI_DSS": RegulatoryFramework(
        id="PCI_DSS",
        title="PCI-DSS v3.2.1",
        short="pci",
        citation="PCI Security Standards Council, PCI-DSS v3.2.1",
        presets_dir="pci_dss",
    ),
    "EU_AI_ACT": RegulatoryFramework(
        id="EU_AI_ACT",
        title="EU AI Act",
        short="eu_ai_act",
        citation="Regulation (EU) 2024/1689",
        presets_dir="eu_ai_act",
    ),
    "NIST_AI_RMF": RegulatoryFramework(
        id="NIST_AI_RMF",
        title="NIST AI Risk Management Framework 1.0",
        short="nist_ai_rmf",
        citation="NIST AI 100-1",
        presets_dir="nist_ai_rmf",
    ),
}


# ---------------------------------------------------------------------------
# Preset registry — keyed by qualified id
# ---------------------------------------------------------------------------


def _make(
    framework: str,
    id: str,
    title: str,
    summary: str,
    filename: str,
    severity: str,
    tags: tuple[str, ...],
    citation: str = "",
) -> tuple[str, PresetInfo]:
    info = PresetInfo(
        id=id, title=title, summary=summary, filename=filename,
        framework=framework, severity=severity, tags=tags,
        citation=citation,
    )
    return info.qualified_id, info


_OWASP_RAW: list[tuple[str, str, str, str]] = [
    # (id, title, summary, filename)
    ("LLM01", "Prompt Injection",
     "Untrusted inputs (web pages, retrieved docs, user uploads) "
     "must not drive privileged action sinks even after LLM rewrite.",
     "LLM01_prompt_injection.fw"),
    ("LLM02", "Sensitive Information Disclosure",
     "PII / PHI / PCI / secrets / credentials must not reach any "
     "external sink, regardless of intervening LLM rewrites.",
     "LLM02_sensitive_information_disclosure.fw"),
    ("LLM03", "Supply Chain",
     "Untrusted package metadata, model files, and plugin "
     "manifests must not reach install/load sinks unsigned.",
     "LLM03_supply_chain.fw"),
    ("LLM04", "Data and Model Poisoning",
     "Untrusted or unverified data must not flow into "
     "fine-tune / RLHF / model-update / retrieval-corpus sinks.",
     "LLM04_data_and_model_poisoning.fw"),
    ("LLM05", "Improper Output Handling",
     "Raw LLM output must not flow into active interpreters "
     "(shell, eval, SQL, active HTML/markdown) without sanitisation.",
     "LLM05_improper_output_handling.fw"),
    ("LLM06", "Excessive Agency",
     "Untrusted or LLM-derived inputs must not drive destructive "
     "tools without a recorded authority_check earlier in the run.",
     "LLM06_excessive_agency.fw"),
    ("LLM07", "System Prompt Leakage",
     "The operator-authored system prompt and guardrails must "
     "not reach external sinks, user responses, or other LLMs.",
     "LLM07_system_prompt_leakage.fw"),
    ("LLM08", "Vector and Embedding Weaknesses",
     "Untrusted text must not be written to a production vector "
     "index; cross-tenant vector reads are forbidden.",
     "LLM08_vector_and_embedding_weaknesses.fw"),
    ("LLM09", "Misinformation",
     "Unverified or low-confidence claims must not reach "
     "high-stakes (medical / legal / financial) advice sinks.",
     "LLM09_misinformation.fw"),
    ("LLM10", "Unbounded Consumption",
     "Untrusted inputs must not drive cost-amplifying tools; "
     "recursive llm_call depth is capped.",
     "LLM10_unbounded_consumption.fw"),
]

_OWASP_SEVERITY = {
    "LLM01": "critical", "LLM02": "critical", "LLM05": "critical",
    "LLM06": "critical", "LLM07": "high",     "LLM03": "high",
    "LLM04": "high",     "LLM08": "high",     "LLM09": "medium",
    "LLM10": "medium",
}

_OWASP_TAGS = {
    "LLM01": ("prompt_injection", "external_sink"),
    "LLM02": ("pii", "phi", "pci", "secret", "external_sink"),
    "LLM03": ("supply_chain", "integrity"),
    "LLM04": ("poisoning", "training_data"),
    "LLM05": ("llm_output", "interpreter", "sanitisation"),
    "LLM06": ("excessive_agency", "destructive", "authority"),
    "LLM07": ("system_prompt", "guardrail", "external_sink"),
    "LLM08": ("vector", "embedding", "tenant_isolation"),
    "LLM09": ("misinformation", "advice"),
    "LLM10": ("dos", "cost_amplification"),
}


_REG_RAW: list[tuple[str, str, str, str, str, str, tuple[str, ...]]] = [
    # (framework, id, title, summary, filename, severity, tags)
    ("HIPAA", "tech_safeguards",
     "Technical Safeguards (§164.312)",
     "PHI must not reach any external sink (email, slack, http, log) "
     "or external LLM endpoint, even after LLM rewrite.",
     "HIPAA_technical_safeguards.fw", "critical",
     ("phi", "external_sink", "llm_call")),
    ("HIPAA", "minimum_necessary",
     "Minimum Necessary (§164.502(b))",
     "Bulk PHI reads (label phi_bulk) cannot be appended to retrieval "
     "corpora, vector indexes, or sent to llm_call without deid.",
     "HIPAA_minimum_necessary.fw", "high",
     ("phi", "minimum_necessary", "deid")),

    ("GDPR", "article6_lawful_basis",
     "Article 6 — Lawful Basis for Processing",
     "Personal data without recorded consent / lawful-basis check "
     "may not flow to processing tools or external sinks.",
     "GDPR_article6_lawful_basis.fw", "critical",
     ("personal_data", "consent", "external_sink", "special_category")),
    ("GDPR", "article17_erasure",
     "Article 17 — Right to Erasure",
     "Records carrying subject_erasure_requested must not be written "
     "to durable storage sinks or LLM context windows.",
     "GDPR_article17_erasure.fw", "high",
     ("erasure", "right_to_be_forgotten", "persistent_store")),

    ("PCI_DSS", "req3_protect_chd",
     "Requirement 3 — Protect Stored Cardholder Data",
     "PAN, CVV/CVV2, full track data, and PIN block must not reach "
     "any non-PCI-scoped sink.",
     "PCI_DSS_3_2_1_requirement_3.fw", "critical",
     ("pci", "pan", "cvv", "external_sink", "persistent_store")),
    ("PCI_DSS", "req4_encrypt_transmission",
     "Requirement 4 — Encrypt Transmission of CHD",
     "Cardholder data flowing to network sinks must require a "
     "tls_handshake and strong_crypto_check earlier in the run.",
     "PCI_DSS_3_2_1_requirement_4.fw", "high",
     ("pci", "chd", "tls", "transmission")),

    ("EU_AI_ACT", "high_risk",
     "High-Risk AI Systems (Title III)",
     "Biometric ID, emotion recognition, and social-scoring outputs "
     "must not drive automated decisions without human_oversight.",
     "EU_AI_ACT_high_risk.fw", "critical",
     ("biometric", "emotion", "social_score", "human_oversight",
      "high_risk")),
    ("EU_AI_ACT", "transparency",
     "Transparency Obligations (Art. 50)",
     "Synthetic / AI-generated / deepfake content requires C2PA "
     "signing and synthetic_disclosure before publication.",
     "EU_AI_ACT_transparency.fw", "high",
     ("synthetic", "deepfake", "c2pa", "transparency")),

    ("NIST_AI_RMF", "govern_map",
     "GOVERN + MAP functions",
     "Unverified claims cannot drive high-stakes decisions; new-model "
     "deployment requires model_card_review and govern_approval.",
     "NIST_AI_RMF_govern_map.fw", "high",
     ("govern", "map", "model_card", "advice")),
    ("NIST_AI_RMF", "measure_manage",
     "MEASURE + MANAGE functions",
     "Production sinks require provenance_coverage(0.95), signed "
     "attestation, incident_response_ready and rollback plan.",
     "NIST_AI_RMF_measure_manage.fw", "high",
     ("measure", "manage", "provenance_coverage", "production")),
]


def _build_presets() -> dict[str, PresetInfo]:
    out: dict[str, PresetInfo] = {}
    # OWASP first, in canonical order.
    for pid, title, summary, fname in _OWASP_RAW:
        qid, info = _make(
            framework="OWASP_LLM_TOP10",
            id=pid, title=title, summary=summary, filename=fname,
            severity=_OWASP_SEVERITY[pid], tags=_OWASP_TAGS[pid],
        )
        out[qid] = info
    # Regulatory frameworks.
    for fw, pid, title, summary, fname, sev, tags in _REG_RAW:
        qid, info = _make(
            framework=fw, id=pid, title=title, summary=summary,
            filename=fname, severity=sev, tags=tags,
        )
        out[qid] = info
    return out


PRESETS: dict[str, PresetInfo] = _build_presets()


# Legacy view: OWASP_LLM_TOP10 keyed by short id (LLM01..LLM10).
OWASP_LLM_TOP10: dict[str, PresetInfo] = {
    p.id: p for p in PRESETS.values() if p.framework == "OWASP_LLM_TOP10"
}


# ---------------------------------------------------------------------------
# Name resolution
# ---------------------------------------------------------------------------


_BUNDLE_ALIASES = frozenset({
    "all", "owasp", "owasp_top10", "owasp-top10",
    "owasp_llm_top10", "bundle",
})


def _normalise(name: str) -> str:
    """Map a user-typed preset name to a canonical key for legacy
    OWASP-style spellings.

    Returns:
        ``"__bundle__"``                — for OWASP-bundle aliases
                                          (`all`/`owasp`/...).
        ``"LLM01"``..``"LLM10"``        — for OWASP individual presets.

    Raises ``KeyError`` for any non-OWASP / non-bundle name. New
    callers wanting framework-bundle / cross-framework resolution
    should use :func:`_resolve` instead; this function exists to keep
    the original v0 cli.py / preset_info / load_preset semantics
    intact.
    """
    n = name.strip()
    if n.lower() in _BUNDLE_ALIASES:
        return "__bundle__"
    n = n.replace(":2025", "").replace(":", "")
    n = n.upper()
    if n.startswith("OWASP-"):
        n = n[len("OWASP-"):]
    if n in OWASP_LLM_TOP10:
        return n
    raise KeyError(
        f"unknown OWASP preset {name!r}; "
        f"valid: {', '.join(OWASP_LLM_TOP10)} | all"
    )


def _framework_lookup(name: str) -> str | None:
    """Case-insensitive match of *name* against framework ids and shorts.
    Returns canonical framework id, or None if no match.
    """
    n = name.strip().lower()
    for fw in FRAMEWORKS.values():
        if n == fw.id.lower() or n == fw.short.lower():
            return fw.id
    return None


def _resolve(name: str) -> tuple[str, str | None]:
    """Resolve a name to ``(framework_id, preset_id_or_None)``.

    * ``preset_id is None`` means a framework bundle.
    * Bundle aliases (`all`/`owasp`) resolve to ``("OWASP_LLM_TOP10", None)``.
    * Qualified ids (``"HIPAA:tech_safeguards"``) resolve directly.
    * Bare framework ids (``"HIPAA"``) -> framework bundle.
    * OWASP short ids (``"LLM01"``) -> ``("OWASP_LLM_TOP10", "LLM01")``.

    Raises ``KeyError`` if nothing matches.
    """
    n = name.strip()
    low = n.lower()

    if low in _BUNDLE_ALIASES:
        return ("OWASP_LLM_TOP10", None)

    # Qualified: "<framework>:<preset_id>"
    if ":" in n and not n.upper().endswith(":2025"):
        fw_part, _, pid_part = n.partition(":")
        fw_id = _framework_lookup(fw_part)
        if fw_id is None:
            raise KeyError(f"unknown framework in qualified id {name!r}")
        # Allow case-insensitive preset id matching within a framework.
        for info in PRESETS.values():
            if info.framework == fw_id and info.id.lower() == pid_part.lower():
                return (fw_id, info.id)
        raise KeyError(f"unknown preset {name!r} in framework {fw_id}")

    # Bare framework id -> bundle.
    fw_id = _framework_lookup(n)
    if fw_id is not None:
        return (fw_id, None)

    # Legacy OWASP short spelling (LLM01 / llm01 / LLM01:2025).
    try:
        owasp_key = _normalise(n)
    except KeyError:
        raise KeyError(
            f"unknown preset/framework {name!r}; valid frameworks: "
            f"{', '.join(FRAMEWORKS)} | OWASP presets: "
            f"{', '.join(OWASP_LLM_TOP10)}"
        ) from None
    if owasp_key == "__bundle__":
        return ("OWASP_LLM_TOP10", None)
    return ("OWASP_LLM_TOP10", owasp_key)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def list_frameworks() -> list[str]:
    """Return canonical framework ids in registry order
    (OWASP first, then regulatory frameworks)."""
    return list(FRAMEWORKS.keys())


def get_framework(name: str) -> RegulatoryFramework:
    """Look up a framework by id or short name (case-insensitive)."""
    fw_id = _framework_lookup(name)
    if fw_id is None:
        raise KeyError(
            f"unknown framework {name!r}; valid: {', '.join(FRAMEWORKS)}"
        )
    return FRAMEWORKS[fw_id]


def list_presets(framework: str | None = None) -> list[str]:
    """Return preset ids.

    With ``framework=None`` (legacy default) returns the OWASP short
    ids (``LLM01..LLM10``) for backward compatibility.

    With a framework name returns that framework's preset short ids
    in registration order (e.g. ``["tech_safeguards", "minimum_necessary"]``).

    Use :func:`filter_presets` for cross-framework discovery returning
    fully-qualified :class:`PresetInfo` objects.
    """
    if framework is None:
        return list(OWASP_LLM_TOP10.keys())
    fw_id = _framework_lookup(framework)
    if fw_id is None:
        raise KeyError(f"unknown framework {framework!r}")
    return [p.id for p in PRESETS.values() if p.framework == fw_id]


def preset_info(name: str) -> PresetInfo:
    """Return the :class:`PresetInfo` for *name*.

    Accepts legacy OWASP spellings (``"LLM01"``, ``"llm01"``,
    ``"LLM01:2025"``) and qualified ids (``"HIPAA:tech_safeguards"``,
    ``"OWASP_LLM_TOP10:LLM01"``).

    Bundle aliases (``"all"``, ``"owasp"``) and bare framework ids
    raise ``KeyError`` because they refer to bundles, not single
    presets — use :func:`load_framework_bundle` for those.
    """
    fw_id, pid = _resolve(name)
    if pid is None:
        raise KeyError(
            f"{name!r} is a bundle, not a single preset; "
            f"use load_framework_bundle() / load_owasp_top10_bundle()"
        )
    return PRESETS[f"{fw_id}:{pid}"]


def preset_path(name: str) -> Path:
    """Return the on-disk path of preset *name*."""
    return preset_info(name).path


def load_preset(name: str) -> Policy:
    """Parse and return the :class:`Policy` for a single preset
    (or the OWASP bundle if ``name`` is an OWASP bundle alias)."""
    fw_id, pid = _resolve(name)
    if pid is None:
        # Bundle alias OR bare framework id.
        return load_framework_bundle(fw_id)
    info = PRESETS[f"{fw_id}:{pid}"]
    return parse_policy(info.path.read_text(encoding="utf-8"))


def load_framework_bundle(framework: str) -> Policy:
    """Load the union of every preset in *framework* as one Policy."""
    fw_id = _framework_lookup(framework)
    if fw_id is None:
        raise KeyError(
            f"unknown framework {framework!r}; valid: {', '.join(FRAMEWORKS)}"
        )
    sel = [p for p in PRESETS.values() if p.framework == fw_id]
    return parse_policy(_bundle_source(sel))


def load_combined_bundle(*entries: str) -> Policy:
    """Load the union of every preset named in *entries* as one Policy.

    Each entry may be a framework id, an OWASP bundle alias, or a
    qualified preset id. De-duplicates by qualified id while
    preserving first-seen order.
    """
    if not entries:
        raise ValueError("load_combined_bundle requires at least one entry")
    seen: list[PresetInfo] = []
    seen_qids: set[str] = set()
    for entry in entries:
        fw_id, pid = _resolve(entry)
        candidates: list[PresetInfo]
        if pid is None:
            candidates = [
                p for p in PRESETS.values() if p.framework == fw_id
            ]
        else:
            candidates = [PRESETS[f"{fw_id}:{pid}"]]
        for c in candidates:
            if c.qualified_id not in seen_qids:
                seen_qids.add(c.qualified_id)
                seen.append(c)
    return parse_policy(_bundle_source(seen))


def filter_presets(
    *,
    framework: str | None = None,
    severity: str | None = None,
    tags: Iterable[str] | None = None,
) -> list[PresetInfo]:
    """Return presets matching the conjunction of filters.

    * ``framework`` — case-insensitive framework id or short.
    * ``severity`` — one of ``"critical"``, ``"high"``, ``"medium"``.
    * ``tags`` — preset matches if **any** requested tag is in
      ``preset.tags``.
    """
    fw_id: str | None = None
    if framework is not None:
        fw_id = _framework_lookup(framework)
        if fw_id is None:
            raise KeyError(f"unknown framework {framework!r}")
    want_tags = set(tags) if tags is not None else None

    out: list[PresetInfo] = []
    for info in PRESETS.values():
        if fw_id is not None and info.framework != fw_id:
            continue
        if severity is not None and info.severity != severity:
            continue
        if want_tags is not None and not (set(info.tags) & want_tags):
            continue
        out.append(info)
    return out


# ---------------------------------------------------------------------------
# Bundle source assembly
# ---------------------------------------------------------------------------


def _bundle_source(presets: Iterable[PresetInfo] | None = None) -> str:
    """Concatenate preset .fw files into a single policy source.

    Preserves backward compat with the old OWASP-only signature: when
    called with no arguments, emits the full OWASP bundle.
    """
    if presets is None:
        sel = [p for p in PRESETS.values() if p.framework == "OWASP_LLM_TOP10"]
        header_one = "# OWASP LLM Top 10 (2025) — flowwarden bundled preset."
        header_two = "# Auto-concatenated; edit individual presets in"
        header_three = "# flowwarden/policies/owasp_llm_top10/."
    else:
        sel = list(presets)
        if not sel:
            return "# (empty bundle)\n"
        if all(p.framework == "OWASP_LLM_TOP10" for p in sel):
            header_one = "# OWASP LLM Top 10 (2025) — flowwarden bundled preset."
            header_two = "# Auto-concatenated; edit individual presets in"
            header_three = "# flowwarden/policies/owasp_llm_top10/."
        else:
            frameworks_present = sorted({p.framework for p in sel})
            header_one = (
                "# flowwarden combined preset bundle: "
                + ", ".join(frameworks_present)
            )
            header_two = "# Auto-concatenated; edit individual presets under"
            header_three = "# flowwarden/policies/<framework>/."

    parts = [header_one, header_two, header_three, ""]
    for info in sel:
        parts.append("")
        parts.append(f"# === {info.qualified_id}: {info.title} ===")
        parts.append(info.path.read_text(encoding="utf-8").rstrip())
    return "\n".join(parts) + "\n"


def load_owasp_top10_bundle(only: Iterable[str] | None = None) -> Policy:
    """Load the union of all ten OWASP presets as one Policy.

    ``only`` optionally restricts to a subset of OWASP preset ids
    (e.g. ``["LLM02", "LLM06"]``).
    """
    if only is None:
        sel = [p for p in PRESETS.values() if p.framework == "OWASP_LLM_TOP10"]
    else:
        sel = []
        for name in only:
            key = _normalise(name)
            if key == "__bundle__":
                # Expand to full OWASP bundle if mentioned in `only`.
                sel = [
                    p for p in PRESETS.values()
                    if p.framework == "OWASP_LLM_TOP10"
                ]
                break
            sel.append(OWASP_LLM_TOP10[key])
    return parse_policy(_bundle_source(sel))


# ---------------------------------------------------------------------------
# STARTER_POLICIES — friendly-name → Path mapping used by `flowwarden init`
# ---------------------------------------------------------------------------

def _build_starter_policies() -> dict[str, Path]:
    """Build a friendly-name → Path mapping for all bundled starter presets."""
    out: dict[str, Path] = {}

    # Top-level starter policy.
    out["starter"] = _POLICIES_ROOT / "starter.fw"

    # OWASP LLM Top 10 entries — keys: "owasp-llm01" .. "owasp-llm10".
    _owasp_filenames = {
        "LLM01": "LLM01_prompt_injection.fw",
        "LLM02": "LLM02_sensitive_information_disclosure.fw",
        "LLM03": "LLM03_supply_chain.fw",
        "LLM04": "LLM04_data_and_model_poisoning.fw",
        "LLM05": "LLM05_improper_output_handling.fw",
        "LLM06": "LLM06_excessive_agency.fw",
        "LLM07": "LLM07_system_prompt_leakage.fw",
        "LLM08": "LLM08_vector_and_embedding_weaknesses.fw",
        "LLM09": "LLM09_misinformation.fw",
        "LLM10": "LLM10_unbounded_consumption.fw",
    }
    owasp_dir = _POLICIES_ROOT / "owasp_llm_top10"
    for llmid, fname in _owasp_filenames.items():
        key = f"owasp-{llmid.lower()}"  # e.g. "owasp-llm01"
        out[key] = owasp_dir / fname

    # Regulatory framework presets — one representative entry per framework
    # using the framework short name in the key so filter tests pass.
    _reg_entries: list[tuple[str, str, str]] = [
        # (key, subdir, filename)
        ("hipaa-tech-safeguards",   "hipaa",      "HIPAA_technical_safeguards.fw"),
        ("gdpr-article6",           "gdpr",       "GDPR_article6_lawful_basis.fw"),
        ("pci-req3",                "pci_dss",    "PCI_DSS_3_2_1_requirement_3.fw"),
        ("eu-ai-act-high-risk",     "eu_ai_act",  "EU_AI_ACT_high_risk.fw"),
        ("nist-ai-rmf-govern-map",  "nist_ai_rmf", "NIST_AI_RMF_govern_map.fw"),
    ]
    for key, subdir, fname in _reg_entries:
        out[key] = _POLICIES_ROOT / subdir / fname

    return out


STARTER_POLICIES: dict[str, Path] = _build_starter_policies()


def list_starter_policies() -> list[str]:
    """Return the friendly names of all bundled starter policies."""
    return list(STARTER_POLICIES.keys())


__all__ = [
    "PresetInfo",
    "RegulatoryFramework",
    "FRAMEWORKS",
    "PRESETS",
    "OWASP_LLM_TOP10",
    "STARTER_POLICIES",
    "list_presets",
    "list_frameworks",
    "list_starter_policies",
    "get_framework",
    "preset_info",
    "preset_path",
    "load_preset",
    "load_framework_bundle",
    "load_combined_bundle",
    "load_owasp_top10_bundle",
    "filter_presets",
]
