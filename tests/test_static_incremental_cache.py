"""Tests for the incremental static-analyser cache (step 41).

The cache must:

1. Produce identical results to a non-cached run (correctness).
2. Skip re-parse for files whose content hash is unchanged.
3. Invalidate exactly the files whose source has changed (content-hash miss).
4. Tolerate corrupt / missing / version-mismatched cache files
   without raising.
5. Re-walk flow records when the global tool table changes, even if
   individual files' source bytes are unchanged.
6. Treat same-content files as a cache HIT even when mtime differs
   (the content-hash key is more robust than mtime+size).
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from flowwarden.static import (
    StaticCache,
    analyse_flows,
)
from flowwarden.static._cache import (
    CACHE_FORMAT_VERSION,
    FileCacheEntry,
    StaticCacheState,
    compute_tools_hash,
)


PII_LABEL = "PII = Label('pii')\n"


def _write_simple_agent(root: Path) -> None:
    (root / "pkg").mkdir()
    (root / "pkg" / "__init__.py").write_text("")
    (root / "pkg" / "src.py").write_text(
        "from flowwarden import tool, Label\n"
        + PII_LABEL
        + "\n"
        "@tool(returns=PII)\n"
        "def get_record(x: str) -> str:\n"
        "    return 'row=' + x\n"
        "\n"
        '@tool(accepts={"body": "external"})\n'
        "def send(body: str) -> None:\n"
        "    return None\n"
        "\n"
        "def driver(seed: str) -> None:\n"
        "    rec = get_record(seed)\n"
        "    msg = 'sum: ' + rec\n"
        "    send(body=msg)\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# Correctness
# ---------------------------------------------------------------------------


def test_cached_result_matches_uncached(tmp_path: Path) -> None:
    _write_simple_agent(tmp_path)
    cache_path = tmp_path / ".fw-cache.pkl"

    plain = analyse_flows(tmp_path)
    cached_first = analyse_flows(tmp_path, cache=cache_path)
    cached_second = analyse_flows(tmp_path, cache=cache_path)

    assert [t.name for t in plain.tools] == [t.name for t in cached_first.tools]
    assert [t.name for t in plain.tools] == [t.name for t in cached_second.tools]
    assert len(plain.flows) == len(cached_first.flows) == len(cached_second.flows)
    assert len(plain.flows) >= 1


def test_cache_persists_to_disk(tmp_path: Path) -> None:
    _write_simple_agent(tmp_path)
    cache_path = tmp_path / "cache.pkl"
    analyse_flows(tmp_path, cache=cache_path)
    assert cache_path.exists()
    assert cache_path.stat().st_size > 0


# ---------------------------------------------------------------------------
# Skip re-parse on cache hit
# ---------------------------------------------------------------------------


def test_unchanged_files_skip_ast_parse(tmp_path: Path) -> None:
    _write_simple_agent(tmp_path)
    cache_path = tmp_path / "cache.pkl"

    # Prime the cache.
    analyse_flows(tmp_path, cache=cache_path)

    # On the second run, with no source changes, no ast.parse calls
    # should happen at all (the cache holds tools, wrappers, AND flows
    # because the global tools_hash is also stable).
    import flowwarden.static as st

    parse_count = {"n": 0}
    real_parse = st.ast.parse

    def counting_parse(*a, **kw):
        parse_count["n"] += 1
        return real_parse(*a, **kw)

    with patch.object(st.ast, "parse", counting_parse):
        analyse_flows(tmp_path, cache=cache_path)

    assert parse_count["n"] == 0, (
        f"expected 0 ast.parse calls on a fully-warm cache, got {parse_count['n']}"
    )


def test_changed_file_triggers_reparse_only_for_that_file(tmp_path: Path) -> None:
    _write_simple_agent(tmp_path)
    # Add a second module so we can verify only the touched one
    # re-parses.
    (tmp_path / "pkg" / "src2.py").write_text(
        "from flowwarden import tool, Label\n"
        + PII_LABEL
        + "@tool(returns=PII)\n"
        "def other(x: str) -> str: return x\n",
        encoding="utf-8",
    )
    cache_path = tmp_path / "cache.pkl"
    analyse_flows(tmp_path, cache=cache_path)

    # Touch only src.py (modify the body comment, doesn't change tools).
    src_py = tmp_path / "pkg" / "src.py"
    text = src_py.read_text() + "\n# tweak\n"
    # Updating the content ensures the content-hash changes, triggering a re-parse.
    src_py.write_text(text)

    import flowwarden.static as st

    parsed: list[str] = []
    real_parse = st.ast.parse

    def tracking_parse(source, *a, **kw):
        # Tag with source length to roughly identify which file.
        parsed.append(f"len={len(source) if isinstance(source, str) else 0}")
        return real_parse(source, *a, **kw)

    with patch.object(st.ast, "parse", tracking_parse):
        analyse_flows(tmp_path, cache=cache_path)

    # Exactly one re-parse for the changed file.
    assert len(parsed) == 1, parsed


# ---------------------------------------------------------------------------
# Invalidation
# ---------------------------------------------------------------------------


def test_changing_a_tool_signature_invalidates_flow_cache(tmp_path: Path) -> None:
    """If a tool's ``returns=`` annotation changes, every cached flow
    must be re-walked because labels propagate through tool_by_name."""
    _write_simple_agent(tmp_path)
    cache_path = tmp_path / "cache.pkl"
    analyse_flows(tmp_path, cache=cache_path)

    src_py = tmp_path / "pkg" / "src.py"
    txt = src_py.read_text().replace(
        "@tool(returns=PII)",
        '@tool(returns=Label("phi"))',
    )
    src_py.write_text(txt)

    res = analyse_flows(tmp_path, cache=cache_path)
    # Tool's returns expression should be the new one.
    g = next(t for t in res.tools if t.name == "get_record")
    assert g.returns in ('Label("phi")', "Label('phi')"), g.returns


def test_corrupt_cache_is_silently_replaced(tmp_path: Path) -> None:
    _write_simple_agent(tmp_path)
    cache_path = tmp_path / "cache.pkl"
    cache_path.write_bytes(b"\x00not a real pickle\xff")

    res = analyse_flows(tmp_path, cache=cache_path)
    assert len(res.tools) == 2
    # Cache was rewritten with a valid state.
    assert cache_path.read_bytes() != b"\x00not a real pickle\xff"


def test_version_mismatch_cache_is_ignored(tmp_path: Path) -> None:
    _write_simple_agent(tmp_path)
    cache_path = tmp_path / "cache.pkl"
    bad = StaticCacheState(version=CACHE_FORMAT_VERSION + 99)
    StaticCache(cache_path).save(bad)
    # Corrupt-style: even though the file is valid pickle, the version
    # is wrong, so it must be discarded silently.
    res = analyse_flows(tmp_path, cache=cache_path)
    assert len(res.tools) == 2


def test_clear_drops_state(tmp_path: Path) -> None:
    _write_simple_agent(tmp_path)
    cache_path = tmp_path / "cache.pkl"
    c = StaticCache(cache_path)
    analyse_flows(tmp_path, cache=c)
    assert cache_path.exists()
    c.clear()
    assert not cache_path.exists()


# ---------------------------------------------------------------------------
# tools_hash stability
# ---------------------------------------------------------------------------


def test_tools_hash_is_independent_of_source_position(tmp_path: Path) -> None:
    """The tools_hash must NOT change when only ``file`` / ``line``
    fields change — those are positional metadata. Otherwise a benign
    formatting edit anywhere would invalidate every flow cache."""
    from flowwarden.static import StaticToolDef, LabelHint

    a = StaticToolDef(name="t", file="a.py", line=1, returns="PII")
    b = StaticToolDef(name="t", file="a.py", line=999, returns="PII")
    assert compute_tools_hash([a]) == compute_tools_hash([b])


def test_tools_hash_changes_with_returns_change() -> None:
    from flowwarden.static import StaticToolDef

    a = StaticToolDef(name="t", file="x.py", line=1, returns="PII")
    b = StaticToolDef(name="t", file="x.py", line=1, returns="PHI")
    assert compute_tools_hash([a]) != compute_tools_hash([b])


# ---------------------------------------------------------------------------
# Cache accepts both StaticCache and path-like
# ---------------------------------------------------------------------------


def test_cache_accepts_path_or_object(tmp_path: Path) -> None:
    _write_simple_agent(tmp_path)
    p = tmp_path / "cache.pkl"

    r1 = analyse_flows(tmp_path, cache=p)
    r2 = analyse_flows(tmp_path, cache=StaticCache(p))
    assert len(r1.flows) == len(r2.flows)


# ---------------------------------------------------------------------------
# Performance (smoke): repeat cached run is much faster than first run
# on a non-trivial fixture.
# ---------------------------------------------------------------------------


def test_warm_run_faster_than_cold_run(tmp_path: Path) -> None:
    # 30-module synthetic fixture; this is large enough to make the
    # parse cost measurable on slow CI runners.
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    for m in range(30):
        body = (
            "from flowwarden import tool, Label\n"
            "PII = Label('pii')\n"
            "@tool(returns=PII)\n"
            f"def t_{m}_a(x: str) -> str: return x\n"
            '@tool(accepts={"body": "external"})\n'
            f"def t_{m}_b(body: str) -> None: return None\n"
            f"def driver_{m}(s: str) -> None:\n"
            f"    rec = t_{m}_a(s)\n"
            f"    t_{m}_b(body='hi ' + rec)\n"
        )
        (pkg / f"m{m}.py").write_text(body)

    cache_path = tmp_path / "cache.pkl"

    t0 = time.perf_counter()
    analyse_flows(tmp_path, cache=cache_path)
    cold = time.perf_counter() - t0

    t1 = time.perf_counter()
    analyse_flows(tmp_path, cache=cache_path)
    warm = time.perf_counter() - t1

    # Warm should be strictly faster, often dramatically so. We accept
    # any speedup since wall-clocks are noisy on CI.
    assert warm <= cold * 1.05, (
        f"warm cached run ({warm:.4f}s) should be <= cold ({cold:.4f}s)"
    )


# ---------------------------------------------------------------------------
# Content-hash keying: same bytes, different mtime → cache HIT
# ---------------------------------------------------------------------------


def test_same_content_different_mtime_is_a_cache_hit(tmp_path: Path) -> None:
    """The primary cache key is the SHA-256 content hash, NOT (mtime, size).

    If a file is overwritten with identical bytes (e.g. after ``git checkout``
    or a no-op save), the cache must recognise it as unchanged and skip
    ast.parse entirely.
    """
    _write_simple_agent(tmp_path)
    cache_path = tmp_path / "cache.pkl"
    analyse_flows(tmp_path, cache=cache_path)

    # Overwrite src.py with its own content (identical bytes, but the OS
    # will give it a new mtime_ns).
    src_py = tmp_path / "pkg" / "src.py"
    original = src_py.read_bytes()
    src_py.write_bytes(original)  # same content, new mtime

    import flowwarden.static as st

    parse_count = {"n": 0}
    real_parse = st.ast.parse

    def counting_parse(*a, **kw):
        parse_count["n"] += 1
        return real_parse(*a, **kw)

    with patch.object(st.ast, "parse", counting_parse):
        analyse_flows(tmp_path, cache=cache_path)

    assert parse_count["n"] == 0, (
        f"content-hash cache must treat same-content file as a hit even after "
        f"mtime change; got {parse_count['n']} ast.parse call(s)"
    )
