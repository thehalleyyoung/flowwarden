"""Optional integrations with sibling OSS tools.

Currently available:
  - :mod:`flowwarden.integrations.stepback` — records every guarded run as a
    ``.sb`` trace (stepback format) so regressions can be replayed and
    debugged with `stepback replay`.
  - :mod:`flowwarden.integrations.toolwarden` — cross-references per-call
    policy decisions and cross-call dataflow attestations with a toolwarden
    ``AuditLog``, keyed by a shared ``run_id``.
  - :mod:`flowwarden.integrations.ragdoctor` — converts flowwarden provenance
    graphs into ragdoctor-compatible ``Trace`` dicts so ragdoctor can track
    *marker-preservation drift* (the rate at which an LLM stops preserving
    ``<fw:span>`` tags) across runs and alert when the rate drops below the
    v0.1 target of ≥ 99.5 %.
  - :mod:`flowwarden.integrations.vscode` — generates VS Code
    ``settings.json`` snippets that wire ``flowwarden policy lint`` and
    ``flowwarden static`` as editor tasks with a problem-matcher so policy
    and annotation errors surface inline in the VS Code Problems panel.
"""
