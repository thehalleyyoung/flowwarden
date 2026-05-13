"""Signed quarterly evidence reports for the regulator tier.

A **quarterly evidence report** (``.evidence.json``) is a signed,
self-contained JSON document summarising the compliance-relevant events
that flowwarden observed and attested during a given calendar quarter for
a specific regulatory framework.  It is designed to be handed to an
auditor alongside custody bundles and attestation packs.

The report contains only hashes and aggregate statistics — never raw
prompt/response payloads — so it is safe to share across trust
boundaries even when the underlying runs include sensitive data.

Report structure
----------------
::

    {
        "body": {
            "schema":             "flowwarden.evidence_report.v1",
            "format_version":     "1",
            "report_id":          "<uuid4>",
            "created_at":         "<iso8601-utc>",
            "flowwarden_version": "...",
            "framework_id":       "HIPAA",
            "framework_citation": "45 CFR §164.302–318",
            "period":             "2026-Q1",
            "period_start":       "2026-01-01T00:00:00Z",
            "period_end":         "2026-03-31T23:59:59Z",
            "policy_digest":      "sha256:<hex>",
            "runs": [
                {
                    "run_id":             "<uuid>",
                    "source":             "custody_bundle | attestation | raw",
                    "attestation_hash":   "sha256:<hex>",
                    "custody_hash":       "sha256:<hex> | null",
                    "verified":           true | false,
                    "verification_note":  "...",
                    "violation_count":    3,
                    "violations_by_rule": {"rule_id": count, ...}
                }
            ],
            "summary": {
                "run_count":         42,
                "verified_count":    41,
                "total_violations":  3,
                "violations_by_rule":{"rule_id": count, ...},
                "coverage_lower_bound": 0.92
            }
        },
        "signature_chain": [ ... ]
    }

Public API
----------
- :func:`build_quarterly_evidence_report` — build + sign a report from
  custody bundles and/or bare attestation dicts.
- :func:`verify_evidence_report` — verify the Ed25519 signature chain
  and return a structured :class:`EvidenceReportVerification` result.
- :func:`load_evidence_report` — load and (optionally) verify from disk.
- :class:`EvidenceReport` — the typed wrapper returned by build/load.
- :class:`EvidenceReportVerification` — structured verification result.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._version import __version__
from .presets import FRAMEWORKS
from .provenance import signing as _signing
from .provenance.signing import SignerKey

__all__ = [
    "EVIDENCE_REPORT_SCHEMA",
    "EVIDENCE_REPORT_FORMAT_VERSION",
    "EvidenceReport",
    "EvidenceReportVerification",
    "RunEntry",
    "EvidenceReportSummary",
    "GeneratedReport",
    "build_quarterly_evidence_report",
    "verify_evidence_report",
    "load_evidence_report",
    "generate_evidence_report",
    "InvalidPeriodError",
    "UnknownFrameworkError",
    "UnsupportedFormatError",
]

EVIDENCE_REPORT_SCHEMA = "flowwarden.evidence_report.v1"
EVIDENCE_REPORT_FORMAT_VERSION = "1"


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class InvalidPeriodError(ValueError):
    """Raised when the period string is not a valid ``YYYY-QN`` token."""


class UnknownFrameworkError(KeyError):
    """Raised when *framework_id* is not in the FRAMEWORKS registry."""


class UnsupportedFormatError(ValueError):
    """Raised when an unsupported output format is requested."""


# ---------------------------------------------------------------------------
# Period helpers
# ---------------------------------------------------------------------------

_QUARTER_BOUNDS: dict[int, tuple[str, str]] = {
    1: ("01-01", "03-31"),
    2: ("04-01", "06-30"),
    3: ("07-01", "09-30"),
    4: ("10-01", "12-31"),
}


def _parse_period(period: str) -> tuple[int, int]:
    """Parse ``"YYYY-QN"`` → ``(year, quarter)``.  Raises :class:`InvalidPeriodError`."""
    parts = period.strip().split("-Q")
    if len(parts) != 2:
        raise InvalidPeriodError(
            f"invalid period {period!r}; expected format YYYY-QN (e.g. 2026-Q1)"
        )
    try:
        year = int(parts[0])
        quarter = int(parts[1])
    except ValueError as exc:
        raise InvalidPeriodError(
            f"invalid period {period!r}; year and quarter must be integers"
        ) from exc
    if year < 2000 or year > 2100:
        raise InvalidPeriodError(
            f"invalid period {period!r}; year {year} is outside the expected range"
        )
    if quarter not in (1, 2, 3, 4):
        raise InvalidPeriodError(
            f"invalid period {period!r}; quarter must be 1–4, got {quarter}"
        )
    return year, quarter


def _period_bounds(period: str) -> tuple[str, str]:
    """Return ``(period_start_iso, period_end_iso)`` for a ``YYYY-QN`` string."""
    year, quarter = _parse_period(period)
    start_suffix, end_suffix = _QUARTER_BOUNDS[quarter]
    # Q1: 2026-01-01T00:00:00Z … 2026-03-31T23:59:59Z
    return (
        f"{year}-{start_suffix}T00:00:00Z",
        f"{year}-{end_suffix}T23:59:59Z",
    )


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class RunEntry:
    """Per-run summary included in the evidence report."""

    run_id: str
    source: str                             # "custody_bundle" | "attestation" | "raw"
    attestation_hash: str                   # sha256:<hex>
    custody_hash: str | None                # sha256:<hex> or None
    verified: bool
    verification_note: str
    violation_count: int
    violations_by_rule: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "source": self.source,
            "attestation_hash": self.attestation_hash,
            "custody_hash": self.custody_hash,
            "verified": self.verified,
            "verification_note": self.verification_note,
            "violation_count": self.violation_count,
            "violations_by_rule": dict(self.violations_by_rule),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RunEntry":
        return cls(
            run_id=d["run_id"],
            source=d["source"],
            attestation_hash=d["attestation_hash"],
            custody_hash=d.get("custody_hash"),
            verified=bool(d["verified"]),
            verification_note=d.get("verification_note", ""),
            violation_count=int(d.get("violation_count", 0)),
            violations_by_rule=dict(d.get("violations_by_rule", {})),
        )


@dataclass
class EvidenceReportSummary:
    """Aggregate statistics over all runs in the report."""

    run_count: int
    verified_count: int
    total_violations: int
    violations_by_rule: dict[str, int] = field(default_factory=dict)
    coverage_lower_bound: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_count": self.run_count,
            "verified_count": self.verified_count,
            "total_violations": self.total_violations,
            "violations_by_rule": dict(self.violations_by_rule),
            "coverage_lower_bound": self.coverage_lower_bound,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EvidenceReportSummary":
        return cls(
            run_count=int(d["run_count"]),
            verified_count=int(d["verified_count"]),
            total_violations=int(d["total_violations"]),
            violations_by_rule=dict(d.get("violations_by_rule", {})),
            coverage_lower_bound=float(d.get("coverage_lower_bound", 0.0)),
        )


@dataclass
class EvidenceReport:
    """A signed quarterly evidence report."""

    report_id: str
    created_at: str
    flowwarden_version: str
    framework_id: str
    framework_citation: str
    period: str
    period_start: str
    period_end: str
    policy_digest: str
    runs: list[RunEntry] = field(default_factory=list)
    summary: EvidenceReportSummary = field(
        default_factory=lambda: EvidenceReportSummary(0, 0, 0)
    )
    signature_chain: list[dict[str, Any]] = field(default_factory=list)

    def body(self) -> dict[str, Any]:
        return {
            "schema": EVIDENCE_REPORT_SCHEMA,
            "format_version": EVIDENCE_REPORT_FORMAT_VERSION,
            "report_id": self.report_id,
            "created_at": self.created_at,
            "flowwarden_version": self.flowwarden_version,
            "framework_id": self.framework_id,
            "framework_citation": self.framework_citation,
            "period": self.period,
            "period_start": self.period_start,
            "period_end": self.period_end,
            "policy_digest": self.policy_digest,
            "runs": [r.to_dict() for r in self.runs],
            "summary": self.summary.to_dict(),
        }

    def to_json(self) -> dict[str, Any]:
        return {
            "body": self.body(),
            "signature_chain": list(self.signature_chain),
        }

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> "EvidenceReport":
        body = d["body"]
        return cls(
            report_id=body["report_id"],
            created_at=body["created_at"],
            flowwarden_version=body.get("flowwarden_version", ""),
            framework_id=body["framework_id"],
            framework_citation=body.get("framework_citation", ""),
            period=body["period"],
            period_start=body["period_start"],
            period_end=body["period_end"],
            policy_digest=body.get("policy_digest", ""),
            runs=[RunEntry.from_dict(r) for r in body.get("runs", [])],
            summary=EvidenceReportSummary.from_dict(
                body.get("summary", {})
            ),
            signature_chain=list(d.get("signature_chain", [])),
        )

    def add_signature(self, key: SignerKey) -> dict[str, Any]:
        """Append an Ed25519 chain entry and return the new chain element."""
        entry = _signing.sign_chain_entry(self.body(), self.signature_chain, key)
        self.signature_chain.append(entry)
        return entry

    def verify_signature_chain(self) -> bool:
        """Return True iff the signature chain is structurally valid."""
        return _signing.verify_chain(self.body(), self.signature_chain)


# ---------------------------------------------------------------------------
# Verification result
# ---------------------------------------------------------------------------


@dataclass
class EvidenceReportVerification:
    """Structured result from :func:`verify_evidence_report`."""

    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    report: EvidenceReport | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _sha256_hex(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _digest_attestation(att: dict[str, Any]) -> str:
    return _sha256_hex(_canonical_json(att))


def _try_verify_custody_bundle(bundle_path: Path) -> tuple[bool, str, str | None]:
    """Try to verify a custody bundle.

    Returns ``(verified, note, sha256_of_tarball_bytes)``.
    """
    try:
        raw = bundle_path.read_bytes()
        bundle_hash = _sha256_hex(raw)
    except OSError as exc:
        return False, f"cannot read bundle: {exc}", None

    try:
        from .custody import verify_custody_bundle
        result = verify_custody_bundle(bundle_path)
        if result.ok:
            return True, "custody bundle signature and content-hash verified", bundle_hash
        notes = "; ".join(result.errors or ["unknown verification failure"])
        return False, f"custody bundle verification failed: {notes}", bundle_hash
    except Exception as exc:  # noqa: BLE001
        return False, f"custody bundle verification error: {exc}", bundle_hash


def _extract_runs_from_custody(
    bundle_path: Path,
    verified: bool,
    custody_hash: str | None,
    verification_note: str,
) -> list[RunEntry]:
    """Extract per-run summaries from a custody bundle tarball."""
    import tarfile

    entries: list[RunEntry] = []
    try:
        with tarfile.open(bundle_path, "r:gz") as tf:
            members = tf.getnames()
            att_members = [m for m in members if m.startswith("attestations/") and m.endswith(".json")]
            for att_path in att_members:
                member = tf.getmember(att_path)
                f = tf.extractfile(member)
                if f is None:
                    continue
                att_bytes = f.read()
                try:
                    att = json.loads(att_bytes)
                except json.JSONDecodeError:
                    continue
                run_id = att.get("run_id", att_path)
                att_hash = _sha256_hex(att_bytes)
                policy_decisions = att.get("policy_decisions", [])
                violations = [d for d in policy_decisions if d.get("decision") == "forbid"]
                violations_by_rule: dict[str, int] = {}
                for v in violations:
                    rule_id = v.get("rule_id", "unknown")
                    violations_by_rule[rule_id] = violations_by_rule.get(rule_id, 0) + 1
                entries.append(RunEntry(
                    run_id=run_id,
                    source="custody_bundle",
                    attestation_hash=att_hash,
                    custody_hash=custody_hash,
                    verified=verified,
                    verification_note=verification_note,
                    violation_count=len(violations),
                    violations_by_rule=violations_by_rule,
                ))
    except Exception:  # noqa: BLE001
        pass
    return entries


def _build_summary(runs: list[RunEntry], policy_digest: str) -> EvidenceReportSummary:
    total_violations = sum(r.violation_count for r in runs)
    verified_count = sum(1 for r in runs if r.verified)
    violations_by_rule: dict[str, int] = {}
    for r in runs:
        for rule_id, count in r.violations_by_rule.items():
            violations_by_rule[rule_id] = violations_by_rule.get(rule_id, 0) + count
    coverage_lower_bound = (verified_count / len(runs)) if runs else 0.0
    return EvidenceReportSummary(
        run_count=len(runs),
        verified_count=verified_count,
        total_violations=total_violations,
        violations_by_rule=violations_by_rule,
        coverage_lower_bound=coverage_lower_bound,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def build_quarterly_evidence_report(
    framework_id: str,
    period: str,
    *,
    custody_bundle_paths: list[str | Path] | None = None,
    attestation_dicts: list[dict[str, Any]] | None = None,
    policy_source: str = "",
    signer_key: SignerKey | None = None,
    report_id: str | None = None,
    created_at: str | None = None,
) -> EvidenceReport:
    """Build a signed quarterly evidence report.

    Parameters
    ----------
    framework_id:
        Canonical framework id (``"HIPAA"``, ``"SOC2"``, ``"ISO_27001"``, …).
        Must be registered in :data:`flowwarden.presets.FRAMEWORKS`.
    period:
        Quarter token ``"YYYY-QN"`` (e.g. ``"2026-Q1"``).
    custody_bundle_paths:
        Zero or more paths to ``.custody.tar.gz`` bundles created by
        :func:`flowwarden.custody.create_custody_bundle`.  Each bundle is
        *verified* before its attestations are summarised; unverified bundles
        are still included but marked ``verified=False``.
    attestation_dicts:
        Zero or more raw attestation dicts (``ProvenanceAttestation.to_json()``).
        These are included as ``source="attestation"`` with ``verified=False``
        (no custody-bundle signature to cross-check against).
    policy_source:
        Optional policy source text or version string.  Its SHA-256 is
        recorded as ``policy_digest`` in the report body so the evaluator
        version is pinned.
    signer_key:
        :class:`~flowwarden.provenance.signing.SignerKey` used to add an
        Ed25519 signature chain entry.  If *None*, the report is produced
        unsigned (useful for testing or offline drafts).
    report_id:
        Override the auto-generated UUID4. Mainly for deterministic tests.
    created_at:
        Override the ``created_at`` timestamp (ISO 8601 UTC). Mainly for
        deterministic tests.

    Returns
    -------
    EvidenceReport
        The signed (or unsigned) evidence report.

    Raises
    ------
    UnknownFrameworkError
        If *framework_id* is not in :data:`FRAMEWORKS`.
    InvalidPeriodError
        If *period* is not a valid ``YYYY-QN`` string.
    """
    if framework_id not in FRAMEWORKS:
        raise UnknownFrameworkError(
            f"unknown framework {framework_id!r}; "
            f"registered: {', '.join(FRAMEWORKS)}"
        )
    fw = FRAMEWORKS[framework_id]
    period_start, period_end = _period_bounds(period)

    policy_digest = _sha256_hex(_canonical_json(policy_source or ""))

    runs: list[RunEntry] = []

    for bp in (custody_bundle_paths or []):
        bp = Path(bp)
        verified, note, custody_hash = _try_verify_custody_bundle(bp)
        extracted = _extract_runs_from_custody(bp, verified, custody_hash, note)
        if extracted:
            runs.extend(extracted)
        else:
            # Bundle exists but has no recognisable attestations; record a
            # placeholder entry so the bundle hash appears in the report.
            raw = bp.read_bytes()
            bundle_hash = _sha256_hex(raw)
            runs.append(RunEntry(
                run_id=f"bundle:{bp.name}",
                source="custody_bundle",
                attestation_hash="sha256:" + "0" * 64,
                custody_hash=bundle_hash,
                verified=verified,
                verification_note=note or "no attestations found in bundle",
                violation_count=0,
            ))

    for att in (attestation_dicts or []):
        att_hash = _sha256_hex(_canonical_json(att))
        run_id = att.get("run_id", f"att:{att_hash[:16]}")
        policy_decisions = att.get("policy_decisions", [])
        violations = [d for d in policy_decisions if d.get("decision") == "forbid"]
        violations_by_rule: dict[str, int] = {}
        for v in violations:
            rule_id = v.get("rule_id", "unknown")
            violations_by_rule[rule_id] = violations_by_rule.get(rule_id, 0) + 1
        runs.append(RunEntry(
            run_id=run_id,
            source="attestation",
            attestation_hash=att_hash,
            custody_hash=None,
            verified=False,
            verification_note="raw attestation dict; no custody signature available",
            violation_count=len(violations),
            violations_by_rule=violations_by_rule,
        ))

    summary = _build_summary(runs, policy_digest)

    if created_at is None:
        created_at = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    report = EvidenceReport(
        report_id=report_id or str(uuid.uuid4()),
        created_at=created_at,
        flowwarden_version=__version__,
        framework_id=framework_id,
        framework_citation=fw.citation,
        period=period,
        period_start=period_start,
        period_end=period_end,
        policy_digest=policy_digest,
        runs=runs,
        summary=summary,
    )

    if signer_key is not None:
        report.add_signature(signer_key)

    return report


def verify_evidence_report(
    report_dict: dict[str, Any] | EvidenceReport,
    *,
    trusted_dids: set[str] | None = None,
) -> EvidenceReportVerification:
    """Verify an evidence report's signature chain.

    Parameters
    ----------
    report_dict:
        Either a raw JSON dict (e.g. from ``json.load()``) or an already-
        parsed :class:`EvidenceReport` instance.
    trusted_dids:
        Optional set of trusted Ed25519 DID strings (``"did:key:z6Mk…"``).
        If provided, every signer in the chain must appear in this set.
        Pass ``None`` (the default) to skip DID allowlist checks.

    Returns
    -------
    EvidenceReportVerification
        ``.ok`` is ``True`` iff every check passes.
    """
    errors: list[str] = []
    warnings: list[str] = []

    if isinstance(report_dict, EvidenceReport):
        report = report_dict
    else:
        try:
            report = EvidenceReport.from_json(report_dict)
        except (KeyError, ValueError, TypeError) as exc:
            return EvidenceReportVerification(
                ok=False,
                errors=[f"failed to parse evidence report: {exc}"],
                report=None,
            )

    # Schema / version checks.
    body = report.body()
    if body.get("schema") != EVIDENCE_REPORT_SCHEMA:
        errors.append(
            f"unexpected schema {body.get('schema')!r}; "
            f"expected {EVIDENCE_REPORT_SCHEMA!r}"
        )
    if body.get("format_version") != EVIDENCE_REPORT_FORMAT_VERSION:
        errors.append(
            f"unexpected format_version {body.get('format_version')!r}; "
            f"expected {EVIDENCE_REPORT_FORMAT_VERSION!r}"
        )

    # Framework sanity.
    if report.framework_id not in FRAMEWORKS:
        warnings.append(
            f"framework_id {report.framework_id!r} is not in the local FRAMEWORKS registry"
        )

    # Signature chain.
    if not report.signature_chain:
        warnings.append("evidence report has no signature chain (unsigned)")
    else:
        try:
            chain_ok = _signing.verify_chain(report.body(), report.signature_chain)
        except Exception as exc:  # noqa: BLE001
            chain_ok = False
            errors.append(f"signature chain verification raised: {exc}")
        else:
            if not chain_ok:
                errors.append("Ed25519 signature chain verification failed")
            if trusted_dids is not None:
                signers = _signing.signers_of(report.signature_chain)
                for did in signers:
                    if did not in trusted_dids:
                        errors.append(
                            f"signer {did!r} is not in the trusted_dids allowlist"
                        )

    return EvidenceReportVerification(
        ok=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        report=report,
    )


def load_evidence_report(
    path: str | Path,
    *,
    verify: bool = True,
    trusted_dids: set[str] | None = None,
) -> tuple[EvidenceReport, EvidenceReportVerification]:
    """Load an evidence report from a JSON file.

    Parameters
    ----------
    path:
        Path to a ``.evidence.json`` file.
    verify:
        If ``True`` (the default), verify the signature chain.
    trusted_dids:
        Forwarded to :func:`verify_evidence_report` when *verify* is True.

    Returns
    -------
    (EvidenceReport, EvidenceReportVerification)
        The parsed report and the verification result.  When *verify* is
        ``False``, the verification result has ``ok=True`` and is empty.
    """
    raw = Path(path).read_bytes()
    d = json.loads(raw)
    report = EvidenceReport.from_json(d)
    if verify:
        result = verify_evidence_report(report, trusted_dids=trusted_dids)
    else:
        result = EvidenceReportVerification(ok=True, report=report)
    return report, result


# ---------------------------------------------------------------------------
# Multi-format rendering
# ---------------------------------------------------------------------------

_SUPPORTED_FORMATS = ("json", "html", "pdf")


@dataclass
class GeneratedReport:
    """The result of :func:`generate_evidence_report`.

    Attributes
    ----------
    fmt:
        The requested format (``"json"``, ``"html"``, or ``"pdf"``).
    content:
        The rendered content as a :class:`str` (``"json"`` / ``"html"``) or
        :class:`bytes` (``"pdf"``).
    report:
        The underlying :class:`EvidenceReport` that was rendered.
    """

    fmt: str
    content: str | bytes
    report: EvidenceReport


def _render_html(report: EvidenceReport) -> str:
    """Render an evidence report as a self-contained HTML document."""
    body = report.body()
    summary = body["summary"]
    runs = body.get("runs", [])

    run_rows = ""
    for r in runs:
        verified_cell = "✓ Yes" if r["verified"] else "✗ No"
        rule_str = ", ".join(
            f"{k}: {v}" for k, v in (r.get("violations_by_rule") or {}).items()
        )
        run_rows += (
            f"<tr>"
            f"<td>{r['run_id']}</td>"
            f"<td>{r['source']}</td>"
            f"<td>{verified_cell}</td>"
            f"<td>{r['violation_count']}</td>"
            f"<td>{rule_str or '—'}</td>"
            f"</tr>\n"
        )

    viol_rows = ""
    for rule_id, count in sorted((summary.get("violations_by_rule") or {}).items()):
        viol_rows += f"<tr><td>{rule_id}</td><td>{count}</td></tr>\n"

    sig_info = ""
    if report.signature_chain:
        sigs = "; ".join(
            s.get("signer", "?") for s in report.signature_chain
        )
        sig_info = f"<p><strong>Signature chain:</strong> {sigs}</p>"
    else:
        sig_info = "<p><em>Unsigned (no signature chain)</em></p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>flowwarden Evidence Report — {body['framework_id']} {body['period']}</title>
  <style>
    body {{ font-family: sans-serif; margin: 2rem; color: #222; }}
    h1, h2 {{ color: #1a237e; }}
    table {{ border-collapse: collapse; width: 100%; margin-bottom: 1.5rem; }}
    th, td {{ border: 1px solid #ccc; padding: 0.4rem 0.8rem; text-align: left; }}
    th {{ background: #e8eaf6; }}
    .meta {{ background: #f5f5f5; padding: 1rem; border-radius: 4px; margin-bottom: 1rem; }}
    .ok {{ color: green; }} .fail {{ color: red; }}
  </style>
</head>
<body>
  <h1>flowwarden Quarterly Evidence Report</h1>
  <div class="meta">
    <p><strong>Report ID:</strong> {body['report_id']}</p>
    <p><strong>Generated:</strong> {body['created_at']}</p>
    <p><strong>flowwarden version:</strong> {body['flowwarden_version']}</p>
    <p><strong>Framework:</strong> {body['framework_id']} — {body['framework_citation']}</p>
    <p><strong>Period:</strong> {body['period']} ({body['period_start']} – {body['period_end']})</p>
    <p><strong>Policy digest:</strong> <code>{body['policy_digest']}</code></p>
  </div>

  <h2>Summary</h2>
  <table>
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Total runs</td><td>{summary['run_count']}</td></tr>
    <tr><td>Verified runs</td><td>{summary['verified_count']}</td></tr>
    <tr><td>Total violations</td><td>{summary['total_violations']}</td></tr>
    <tr><td>Coverage lower bound</td><td>{summary['coverage_lower_bound']:.2%}</td></tr>
  </table>

  {'<h2>Violations by rule</h2><table><tr><th>Rule ID</th><th>Count</th></tr>' + viol_rows + '</table>' if viol_rows else ''}

  <h2>Runs ({len(runs)})</h2>
  <table>
    <tr>
      <th>Run ID</th>
      <th>Source</th>
      <th>Verified</th>
      <th>Violations</th>
      <th>By rule</th>
    </tr>
    {run_rows}
  </table>

  <h2>Attestation</h2>
  {sig_info}
  <p><strong>Schema:</strong> {body['schema']} v{body['format_version']}</p>
</body>
</html>
"""


def generate_evidence_report(
    report: EvidenceReport,
    *,
    fmt: str = "json",
    output: str | Path | None = None,
    indent: int = 2,
) -> GeneratedReport:
    """Render an evidence report in the requested output format.

    Parameters
    ----------
    report:
        A fully-built :class:`EvidenceReport` (e.g. from
        :func:`build_quarterly_evidence_report`).
    fmt:
        Output format: ``"json"`` (default), ``"html"``, or ``"pdf"``.
        PDF generation requires the ``weasyprint`` package; an
        :class:`UnsupportedFormatError` is raised if it is not installed.
    output:
        Optional path to write the rendered content.  The parent directory
        is created automatically.  When *None*, the content is returned but
        not written to disk.
    indent:
        JSON indentation level (only used when *fmt* is ``"json"``).

    Returns
    -------
    GeneratedReport
        Contains ``.fmt``, ``.content`` (str or bytes), and ``.report``.

    Raises
    ------
    UnsupportedFormatError
        If *fmt* is not one of ``"json"``, ``"html"``, or ``"pdf"``.
    """
    fmt = fmt.lower()
    if fmt not in _SUPPORTED_FORMATS:
        raise UnsupportedFormatError(
            f"unsupported format {fmt!r}; supported: {', '.join(_SUPPORTED_FORMATS)}"
        )

    if fmt == "json":
        content: str | bytes = json.dumps(report.to_json(), indent=indent, sort_keys=False)
    elif fmt == "html":
        content = _render_html(report)
    else:  # pdf
        html_content = _render_html(report)
        try:
            import weasyprint  # type: ignore[import]
        except ImportError as exc:
            raise UnsupportedFormatError(
                "PDF generation requires 'weasyprint'; install it with "
                "`pip install weasyprint` or `pip install flowwarden[pdf]`"
            ) from exc
        content = weasyprint.HTML(string=html_content).write_pdf()

    if output is not None:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            out_path.write_bytes(content)
        else:
            out_path.write_text(content, encoding="utf-8")

    return GeneratedReport(fmt=fmt, content=content, report=report)
