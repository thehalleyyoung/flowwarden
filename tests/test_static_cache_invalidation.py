"""Tests for StaticCache.invalidate() and StaticCache.warm().

Step 156 in 100_STEPS.md:
    Add ``StaticCache.invalidate(path)`` and ``StaticCache.warm(paths)``
    batch preload; pin with this test module and assert < 100 ms warm
    time on the 200-tool fixture.
"""
from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import patch

import pytest

from flowwarden.static import analyse_flows
from flowwarden.static._cache import StaticCache


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_agent(root: Path, *, extra_comment: str = "") -> None:
    pkg = root / "pkg"
    pkg.mkdir(exist_ok=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "src.py").write_text(
        "from flowwarden import tool, Label\n"
        "PII = Label('pii')\n"
        f"# {extra_comment}\n"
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
        "    send(body='sum: ' + rec)\n",
        encoding="utf-8",
    )


def _write_200_tool_fixture(root: Path, *, modules: int = 40, tools_per_module: int = 5) -> list[Path]:
    """Write a synthetic 200-tool agent fixture under *root*.

    Returns a list of all Python paths emitted.
    """
    pkg = root / "agent_pkg"
    pkg.mkdir(parents=True, exist_ok=True)
    init = pkg / "__init__.py"
    init.write_text(
        "from flowwarden import Label\n"
        "PII = Label('pii')\n"
        "SECRET = Label('secret')\n",
        encoding="utf-8",
    )
    paths: list[Path] = [init]
    for m in range(modules):
        lines: list[str] = [
            "from flowwarden import tool, Label",
            "from agent_pkg import PII, SECRET",
            "",
        ]
        for i in range(tools_per_module):
            lines += [
                f"@tool(returns=PII)",
                f"def src_{m}_{i}(x: str) -> str: return x",
                "",
            ]
        lines += [
            '@tool(accepts={"body": "external"})',
            f"def sink_{m}(body: str) -> None: return None",
            "",
            f"def driver_{m}(s: str) -> None:",
        ]
        for i in range(tools_per_module):
            lines += [
                f"    r{i} = src_{m}_{i}(s)",
            ]
        lines += [
            f"    sink_{m}(body=' '.join([" + ", ".join(f"r{i}" for i in range(tools_per_module)) + "]))",
        ]
        mod = pkg / f"m{m}.py"
        mod.write_text("\n".join(lines), encoding="utf-8")
        paths.append(mod)
    return paths


# ---------------------------------------------------------------------------
# invalidate() tests
# ---------------------------------------------------------------------------


class TestInvalidate:
    def test_invalidate_removes_entry(self, tmp_path: Path) -> None:
        """After invalidate(path), the cache no longer has that entry."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"
        analyse_flows(tmp_path, cache=cache_path)

        c = StaticCache(cache_path)
        src = str(tmp_path / "pkg" / "src.py")
        assert src in c.load().files  # entry present before invalidation

        c.invalidate(tmp_path / "pkg" / "src.py")
        assert src not in c.load().files  # entry removed

    def test_invalidate_nonexistent_path_is_noop(self, tmp_path: Path) -> None:
        """invalidate() on an unknown path does not raise."""
        cache_path = tmp_path / "cache.pkl"
        c = StaticCache(cache_path)
        c.invalidate(tmp_path / "does_not_exist.py")  # must not raise

    def test_invalidate_forces_reparse(self, tmp_path: Path) -> None:
        """After invalidate(), analyse_flows must re-parse the evicted file."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"

        # Warm the cache.
        analyse_flows(tmp_path, cache=cache_path)

        # Invalidate one file.
        src_py = tmp_path / "pkg" / "src.py"
        StaticCache(cache_path).invalidate(src_py)

        import flowwarden.static as st

        parse_count: dict[str, int] = {"n": 0}
        real_parse = st.ast.parse

        def counting_parse(*a, **kw):
            parse_count["n"] += 1
            return real_parse(*a, **kw)

        with patch.object(st.ast, "parse", counting_parse):
            analyse_flows(tmp_path, cache=cache_path)

        assert parse_count["n"] >= 1, (
            "expected at least one re-parse after invalidate()"
        )

    def test_invalidate_other_files_still_cached(self, tmp_path: Path) -> None:
        """Invalidating one file must not evict other files from the cache."""
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "__init__.py").write_text("")
        (pkg / "src.py").write_text(
            "from flowwarden import tool, Label\n"
            "PII = Label('pii')\n"
            "@tool(returns=PII)\n"
            "def get_a(x: str) -> str: return x\n",
            encoding="utf-8",
        )
        (pkg / "other.py").write_text(
            "from flowwarden import tool\n"
            '@tool(accepts={"body": "external"})\n'
            "def send(body: str) -> None: return None\n",
            encoding="utf-8",
        )

        cache_path = tmp_path / "cache.pkl"
        analyse_flows(tmp_path, cache=cache_path)

        c = StaticCache(cache_path)
        other_key = str(pkg / "other.py")
        assert other_key in c.load().files

        c.invalidate(pkg / "src.py")
        assert other_key in c.load().files, "other.py must still be cached"

    def test_invalidate_string_path(self, tmp_path: Path) -> None:
        """invalidate() should accept a plain string as well as a Path."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"
        analyse_flows(tmp_path, cache=cache_path)

        src_str = str(tmp_path / "pkg" / "src.py")
        c = StaticCache(cache_path)
        c.invalidate(src_str)  # pass str, not Path
        assert src_str not in c.load().files


# ---------------------------------------------------------------------------
# warm() tests
# ---------------------------------------------------------------------------


class TestWarm:
    def test_warm_populates_cache(self, tmp_path: Path) -> None:
        """warm() must create cache entries for the supplied paths."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"
        c = StaticCache(cache_path)

        paths = list((tmp_path / "pkg").glob("*.py"))
        c.warm(paths)

        state = c.load()
        for p in paths:
            assert str(p) in state.files, f"{p} not found in cache after warm()"

    def test_warm_skips_parse_for_warmed_files(self, tmp_path: Path) -> None:
        """After warm(), analyse_flows must not re-parse the warmed files."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"
        c = StaticCache(cache_path)

        paths = list(tmp_path.rglob("*.py"))
        c.warm(paths)

        import flowwarden.static as st

        parse_count: dict[str, int] = {"n": 0}
        real_parse = st.ast.parse

        def counting_parse(*a, **kw):
            parse_count["n"] += 1
            return real_parse(*a, **kw)

        with patch.object(st.ast, "parse", counting_parse):
            analyse_flows(tmp_path, cache=c)

        # Tools were pre-warmed; only flows are walked (which doesn't call ast.parse
        # since the tree is built in-memory from the warm pass — but our mock counts
        # only NEW ast.parse calls after warm(), so this should be 0).
        assert parse_count["n"] == 0, (
            f"expected 0 ast.parse calls after warm(); got {parse_count['n']}"
        )

    def test_warm_idempotent(self, tmp_path: Path) -> None:
        """Calling warm() twice on the same paths must not raise and must
        not grow the cache state."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"
        c = StaticCache(cache_path)
        paths = list(tmp_path.rglob("*.py"))

        c.warm(paths)
        size_after_first = len(c.load().files)
        c.warm(paths)
        size_after_second = len(c.load().files)

        assert size_after_first == size_after_second

    def test_warm_ignores_non_python_files(self, tmp_path: Path) -> None:
        """warm() must silently ignore non-``*.py`` paths."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"
        c = StaticCache(cache_path)

        non_py = tmp_path / "notes.txt"
        non_py.write_text("hello")
        c.warm([non_py])  # must not raise

        state = c.load()
        assert str(non_py) not in state.files

    def test_warm_ignores_missing_files(self, tmp_path: Path) -> None:
        """warm() must silently skip files that do not exist."""
        cache_path = tmp_path / "cache.pkl"
        c = StaticCache(cache_path)
        c.warm([tmp_path / "ghost.py"])  # must not raise

    def test_warm_updates_changed_file(self, tmp_path: Path) -> None:
        """After a file is modified, warm() must update its cache entry."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"
        c = StaticCache(cache_path)

        src_py = tmp_path / "pkg" / "src.py"
        c.warm([src_py])
        old_hash = c.load().files[str(src_py)].content_hash

        # Modify the file.
        src_py.write_text(src_py.read_text() + "\n# changed\n")
        c.warm([src_py])
        new_hash = c.load().files[str(src_py)].content_hash

        assert old_hash != new_hash, "cache entry should reflect updated content hash"

    def test_warm_produces_correct_tools(self, tmp_path: Path) -> None:
        """Tools extracted by warm() must match those extracted by analyse_flows."""
        _write_agent(tmp_path)
        cache_path = tmp_path / "cache.pkl"
        c = StaticCache(cache_path)

        paths = list(tmp_path.rglob("*.py"))
        c.warm(paths)

        result = analyse_flows(tmp_path, cache=c)
        tool_names = {t.name for t in result.tools}
        assert "get_record" in tool_names
        assert "send" in tool_names


# ---------------------------------------------------------------------------
# Performance: warm run on 200-tool fixture must complete in < 100 ms
# ---------------------------------------------------------------------------


@pytest.mark.slow
def test_warm_run_under_100ms_on_200_tool_fixture(tmp_path: Path) -> None:
    """A fully-warmed analyse_flows on the 200-tool fixture must be < 100 ms.

    We warm the cache first, then measure the subsequent analyse_flows
    call.  100 ms is a generous budget — on modern hardware the warm
    run is typically < 10 ms since it only loads the pickle and skips
    every ast.parse call.
    """
    paths = _write_200_tool_fixture(tmp_path)
    cache_path = tmp_path / "cache.pkl"
    c = StaticCache(cache_path)

    # Warm the cache (this parses all files — not measured here).
    c.warm(paths)

    # Now measure the warm analyse_flows run.
    t0 = time.perf_counter()
    result = analyse_flows(tmp_path, cache=c)
    elapsed_ms = (time.perf_counter() - t0) * 1000

    # Sanity: the fixture has tools.
    assert len(result.tools) >= 200, f"expected ≥ 200 tools, got {len(result.tools)}"

    assert elapsed_ms < 100, (
        f"warm analyse_flows took {elapsed_ms:.1f} ms on 200-tool fixture; "
        f"budget is 100 ms"
    )
