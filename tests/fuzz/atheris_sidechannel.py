"""Atheris-driven coverage-guided fuzzing for the marker parsers.

This harness is **not** a pytest test. It is invoked manually (or by
the nightly extended suite per 100_STEPS.md §51) as::

    python tests/fuzz/atheris_sidechannel.py -atheris_runs=100000

It complements ``tests/test_sidechannel_fuzz.py`` (Hypothesis-based
property fuzzing that runs in PR CI) by feeding atheris's
coverage-guided byte-stream mutator at the same parsers and asserting
the same invariants: no crash, no hang (atheris kills slow inputs),
and no label leakage from an empty sidechannel.

The harness skips itself with a clean message when atheris is not
installed — atheris requires clang and an LLVM-instrumented Python on
most platforms (see ``pyproject.toml`` extras ``[fuzz]``), so it is
not part of the default install.
"""
from __future__ import annotations

import sys

try:
    import atheris  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - env-dependent
    print("atheris not installed; skipping coverage-guided fuzz harness.")
    sys.exit(0)


with atheris.instrument_imports():
    from flowwarden.sidechannel import (
        Sidechannel,
        label_at,
        parse_markers,
        parse_markers_tree,
        parse_markers_with_rejections,
        strip_markers,
    )


def _one(data: bytes) -> None:
    payload = data.decode("utf-8", errors="replace")
    sc = Sidechannel()  # empty: must never invent labels not in the payload
    # Inline labels that *literally* appear in payload's labels="..." attrs
    # are the only legitimate source of labels for an empty sidechannel.
    inline = set()
    import re as _re
    _open = _re.compile(r'<fw:span\b(?P<a>[^>]*)>')
    _attr = _re.compile(r'(?P<k>[A-Za-z_][\w-]*)\s*=\s*(["\'])(?P<v>[^"\']*)\2')
    for m in _open.finditer(payload):
        for am in _attr.finditer(m.group("a")):
            if am.group("k").lower() == "labels":
                for raw in am.group("v").split(","):
                    raw = raw.strip()
                    if raw:
                        inline.add(raw.split("@", 1)[0])

    spans = parse_markers(payload, sc)
    for s in spans:
        for lbl in s.labels:
            assert lbl.name in inline, (
                f"empty sidechannel invented label {lbl.name!r}; "
                f"inline={inline!r}, payload={payload!r}"
            )
    parse_markers_tree(payload, sc)
    parse_markers_with_rejections(payload, sc, require_signed=True)
    label_at(payload, 0, sc)
    out = strip_markers(payload)
    assert strip_markers(out) == out, "strip_markers is not idempotent"


def main() -> None:
    atheris.Setup(sys.argv, _one)
    atheris.Fuzz()


if __name__ == "__main__":  # pragma: no cover - entry point
    main()
