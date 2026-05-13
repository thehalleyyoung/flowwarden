"""Stable content addressing for flowwarden policies.

100_STEPS §52 — *Stable* `policy.fw@sha256:` content addressing for
attestations.

The CLI used to compute the policy version field of an attestation by
hashing the raw bytes of the ``.fw`` file the operator passed in.  That
worked, but it was *not* stable: any cosmetic edit (a comment fixed,
a trailing whitespace stripped, a blank line inserted, ``\\r\\n`` vs
``\\n`` line endings, the same rules reordered through the printer)
silently produced a *different* digest, even though the resulting
:class:`flowwarden.policy.Policy` was bit-for-bit equivalent.

For attestations that downstream auditors compare against a recorded
policy fingerprint, this is exactly the wrong property:

* an auditor who compiles the same policy from a slightly reformatted
  source must obtain the same fingerprint, or attestations stop
  verifying for trivial reasons; and
* an attacker who renames or subtly mutates a rule must produce a
  *different* fingerprint, so a policy substitution is detectable.

The fix here is to derive the digest from the **canonical Policy IR**
(``Policy.to_dict()``) rather than from the raw source bytes.  Two
source files that ``parse_policy()`` to the same :class:`Policy`
produce the same URI; two that differ in a single operator, label,
threshold, or rule produce different URIs.

When the input cannot be parsed (e.g. the operator pointed
``--policy`` at a malformed file), we fall back to a *normalised*
text digest — line endings normalised to ``\\n``, comments stripped,
trailing whitespace stripped, leading/trailing blank lines removed —
so the URI is still as stable as we can make it without an AST.

The wire form is::

    <basename>@sha256:<hex>

where ``<hex>`` is the full 64-char SHA-256 by default.  Pass
``short=True`` to truncate to the 12-char prefix the existing CLI and
``v0.0.1`` compat artifacts emit.

Note on numeric stability
-------------------------

Policy IRs may contain floats (``config embedding_theta = 0.78``).
We deliberately do **not** route the IR through
:func:`flowwarden.spec.canonical_json_dumps` because that encoder
forbids floats outright.  Instead this module uses a small dedicated
encoder that:

* sorts mapping keys lexicographically;
* preserves list order (rule precedence is significant);
* emits floats via :func:`repr`, which Python guarantees is a
  round-trip-stable representation of the underlying ``double``.

The result is a byte-stable encoding of the IR that's suitable for
hashing, without inheriting the spec's float-rejection rule (which
exists for the on-the-wire attestation envelope, not for our local
content-addressing digest).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Union

from .policy import Policy, parse_policy


__all__ = [
    "POLICY_URI_RE",
    "POLICY_URI_SHORT_LEN",
    "policy_content_uri",
    "policy_content_uri_from_path",
    "parse_policy_content_uri",
    "normalise_policy_source",
    "canonical_policy_ir_bytes",
    "policy_version_string",
]


#: Regex matching the wire form ``<name>@sha256:<hex>``.  ``hex`` may
#: be the full 64-char digest or the 12-char prefix used by the CLI.
POLICY_URI_RE = re.compile(
    r"^(?P<name>[^@\s]+)@sha256:(?P<hex>[0-9a-f]{12,64})$"
)

#: Truncation length used by the CLI for human-friendly URIs.  12 hex
#: chars = 48 bits of collision resistance, matching the prefix
#: emitted in v0.0.1 compat artifacts.
POLICY_URI_SHORT_LEN = 12


# ---------------------------------------------------------------------------
# Source normalisation (fallback path)
# ---------------------------------------------------------------------------


_COMMENT_RE = re.compile(r"#[^\n]*")


def normalise_policy_source(source: str) -> str:
    """Return a whitespace/comment-insensitive normal form of ``source``.

    Used only as a fallback when the source fails to parse — the
    primary content-addressing path is the canonical Policy IR.

    The normal form:

    * decodes BOMs and normalises line endings to ``\\n``;
    * strips ``# ...`` line comments;
    * strips trailing whitespace from every line;
    * drops leading and trailing blank lines;
    * collapses runs of blank lines to a single blank line.

    Two inputs that differ only in whitespace and comments produce the
    same normalised string.
    """
    if source.startswith("\ufeff"):
        source = source[1:]
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    source = _COMMENT_RE.sub("", source)
    lines = [ln.rstrip() for ln in source.split("\n")]
    out: list[str] = []
    blank_run = False
    for ln in lines:
        if ln == "":
            if blank_run:
                continue
            blank_run = True
            out.append("")
        else:
            blank_run = False
            out.append(ln)
    while out and out[0] == "":
        out.pop(0)
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out) + ("\n" if out else "")


# ---------------------------------------------------------------------------
# IR canonicalisation (private)
# ---------------------------------------------------------------------------


class _PolicyIREncoder(json.JSONEncoder):
    """``json`` encoder that handles the few non-JSON-native types the
    Policy IR may contain.

    * tuples → lists (JSON has no tuples);
    * sets / frozensets → sorted lists (deterministic);
    * any object exposing a ``to_dict()`` method → that dict.

    Floats use ``json``'s default encoder, which is repr-based and
    therefore round-trip stable for finite values; non-finite floats
    (``nan`` / ``inf``) are rejected so the digest cannot silently
    encode an undefined runtime value.
    """

    def default(self, obj: Any) -> Any:  # noqa: D401
        if isinstance(obj, (set, frozenset)):
            return sorted(obj, key=repr)
        if isinstance(obj, tuple):
            return list(obj)
        if hasattr(obj, "to_dict") and callable(obj.to_dict):
            return obj.to_dict()
        return super().default(obj)

    def iterencode(self, o, _one_shot: bool = False):  # type: ignore[override]
        # Reject non-finite floats up front for stable digests.
        def _check(value: Any) -> Any:
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(
                    "policy IR contains non-finite float "
                    f"({value!r}); cannot derive a stable digest"
                )
            if isinstance(value, dict):
                for v in value.values():
                    _check(v)
            elif isinstance(value, (list, tuple)):
                for v in value:
                    _check(v)
            return value
        _check(o)
        return super().iterencode(o, _one_shot)


def canonical_policy_ir_bytes(policy: Policy) -> bytes:
    """Return the byte-stable canonical IR encoding of ``policy``.

    Sorted mapping keys, no insignificant whitespace, ``ensure_ascii``
    disabled (the underlying strings are NFC-normalised at parse
    time), and the dedicated encoder above for tuples / sets /
    embedded objects.  Two policies that ``Policy.to_dict()`` to
    equal mappings (modulo the trivia keys below) produce identical
    bytes.

    ``Rule`` and ``TemporalRule`` IR carries source-trivia keys
    ``"raw"`` (the original text of the rule) and ``"line"`` (its
    1-based line number).  Both reflect *where* a rule appeared in
    the source, not *what* it asserts.  We strip them recursively
    before hashing so a comment-induced shift in line numbers, or a
    cosmetic edit that the printer would round-trip away, does not
    perturb the digest.
    """
    ir = _strip_trivia(policy.to_dict())
    return json.dumps(
        ir,
        cls=_PolicyIREncoder,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


#: Keys removed from the Policy IR before content-addressing.  These
#: encode source trivia (raw text, line numbers) that the public
#: ``Policy.to_dict()`` round-trip uses for ``--explain``-style
#: messaging but that has no semantic content for the policy itself.
_TRIVIA_KEYS = frozenset({"raw", "line"})


def _strip_trivia(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: _strip_trivia(v)
            for k, v in value.items()
            if k not in _TRIVIA_KEYS
        }
    if isinstance(value, list):
        return [_strip_trivia(v) for v in value]
    if isinstance(value, tuple):
        return [_strip_trivia(v) for v in value]
    return value


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


PolicyLike = Union[Policy, str, bytes, "Path"]


def _digest_for(source: PolicyLike) -> str:
    """Return the canonical SHA-256 hex for ``source``.

    Order of preference:

    1. ``Policy`` instance → hash the canonical IR.
    2. text/bytes that successfully ``parse_policy()`` → hash the
       canonical IR of the parsed result.
    3. text that fails to parse → hash :func:`normalise_policy_source`
       output as a stable-as-possible fallback.
    """
    if isinstance(source, Policy):
        return hashlib.sha256(canonical_policy_ir_bytes(source)).hexdigest()
    if isinstance(source, bytes):
        text = source.decode("utf-8")
    elif isinstance(source, Path):
        text = source.read_text(encoding="utf-8")
    elif isinstance(source, str):
        text = source
    else:  # pragma: no cover — defensive
        raise TypeError(
            f"policy_content_uri: expected Policy/str/bytes/Path, "
            f"got {type(source).__name__}"
        )
    # Strip a leading UTF-8 BOM if present — a BOM is a wire-format
    # detail of how the file was saved, not a semantic part of the
    # policy.  This also keeps the parsed and fallback paths in
    # agreement: the parser rejects BOMs as unknown characters.
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        policy = parse_policy(text)
    except (SyntaxError, ValueError):
        return hashlib.sha256(
            normalise_policy_source(text).encode("utf-8")
        ).hexdigest()
    return hashlib.sha256(canonical_policy_ir_bytes(policy)).hexdigest()


def policy_content_uri(
    source: PolicyLike,
    *,
    name: str = "policy.fw",
    short: bool = False,
) -> str:
    """Return the stable ``<name>@sha256:<hex>`` URI for ``source``.

    Parameters
    ----------
    source
        Either a parsed :class:`Policy`, the raw policy DSL text
        (``str`` or UTF-8 ``bytes``), or a :class:`Path` pointing at a
        ``.fw`` file.
    name
        The basename to embed in the URI.  Defaults to ``"policy.fw"``;
        callers that want a path-derived basename should use
        :func:`policy_content_uri_from_path` instead.
    short
        If ``True`` truncate the hex digest to
        :data:`POLICY_URI_SHORT_LEN` characters (matches the
        legacy CLI and v0.0.1 compat artifacts).
    """
    if not name or "@" in name or any(c.isspace() for c in name):
        raise ValueError(
            f"policy_content_uri: invalid name {name!r} "
            "(must be non-empty, contain no '@' and no whitespace)"
        )
    hex_digest = _digest_for(source)
    if short:
        hex_digest = hex_digest[:POLICY_URI_SHORT_LEN]
    return f"{name}@sha256:{hex_digest}"


def policy_content_uri_from_path(
    path: str | Path,
    *,
    short: bool = False,
) -> str:
    """Convenience wrapper that derives ``name`` from ``Path(path).name``."""
    p = Path(path)
    return policy_content_uri(p, name=p.name, short=short)


def parse_policy_content_uri(uri: str) -> tuple[str, str]:
    """Parse a ``<name>@sha256:<hex>`` URI into ``(name, hex)``.

    Raises ``ValueError`` if ``uri`` is not in the canonical form.  The
    ``hex`` portion is returned lower-cased; it may be either the full
    64-char digest or the 12-char short form.
    """
    m = POLICY_URI_RE.match(uri.strip())
    if m is None:
        raise ValueError(
            f"not a valid policy content URI: {uri!r} "
            "(expected '<name>@sha256:<hex>')"
        )
    return m.group("name"), m.group("hex").lower()



# ---------------------------------------------------------------------------
# Legacy raw-bytes addressing (v0.0.1 compat)
# ---------------------------------------------------------------------------


def policy_version_string(
    name: str,
    source: str | bytes,
    *,
    short: bool = True,
) -> str:
    """Return the legacy raw-bytes ``<name>@sha256:<hex>`` URI.

    .. deprecated:: 0.1
        Use :func:`policy_content_uri` for new code — it is stable
        under cosmetic edits (whitespace, comments, line endings) where
        this function is not.

    This is the v0.0.1 wire form: a SHA-256 over the literal source
    bytes, with no parsing or normalisation applied.  We retain it
    because the frozen v0.0.1 compat artifacts under
    ``tests/compat/artifacts/v0.0.1/`` pin the resulting digest, and
    that file's purpose is to detect *unintended* drift in the
    on-the-wire shape — so it must continue to compute the digest the
    way v0.0.1 did.

    For everything else, prefer :func:`policy_content_uri`.
    """
    if not name or "@" in name or any(c.isspace() for c in name):
        raise ValueError(
            f"policy_version_string: invalid name {name!r} "
            "(must be non-empty, contain no '@' and no whitespace)"
        )
    if isinstance(source, str):
        data = source.encode("utf-8")
    elif isinstance(source, bytes):
        data = source
    else:  # pragma: no cover — defensive
        raise TypeError(
            f"policy_version_string: expected str/bytes, "
            f"got {type(source).__name__}"
        )
    hex_digest = hashlib.sha256(data).hexdigest()
    if short:
        hex_digest = hex_digest[:POLICY_URI_SHORT_LEN]
    return f"{name}@sha256:{hex_digest}"
