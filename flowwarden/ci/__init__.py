"""flowwarden CI integration package (m7).

Polishes the SARIF emitter for downstream CI consumption (GitHub Code
Scanning, GitLab SAST + Code Quality, generic SARIF tooling), and
ships templated workflow snippets for GitHub Actions and GitLab CI.

This is a *post-processing* layer: it consumes the SARIF document
produced by :func:`flowwarden.static.to_sarif` and re-shapes it for
the consumer at hand. It does not re-run the analyser.

Public surface:

  * fingerprinting / baselining (suppress known findings; surface only
    *new* findings on a PR)
  * severity gating (`--min-level error|warning|note`)
  * GitHub Actions workflow-command emission (`::error file=...`)
  * GitHub `$GITHUB_STEP_SUMMARY` markdown rendering
  * PR-comment markdown rendering
  * GitLab CI Code Quality JSON emission
  * bundled `action.yml` (composite GitHub Action) and
    `.gitlab-ci.yml` template strings
"""
from __future__ import annotations

from .sarif import (
    SARIF_LEVELS,
    add_partial_fingerprints,
    diff_against_baseline,
    extract_baseline,
    fingerprint_result,
    iter_results,
    severity_filter,
    summarise,
)
from .github_action import (
    ACTION_YML,
    GITLAB_CI_YML,
    to_gitlab_codequality,
    to_pr_comment,
    to_step_summary,
    to_workflow_commands,
)

__all__ = [
    "SARIF_LEVELS",
    "ACTION_YML",
    "GITLAB_CI_YML",
    "add_partial_fingerprints",
    "diff_against_baseline",
    "extract_baseline",
    "fingerprint_result",
    "iter_results",
    "severity_filter",
    "summarise",
    "to_gitlab_codequality",
    "to_pr_comment",
    "to_step_summary",
    "to_workflow_commands",
]
