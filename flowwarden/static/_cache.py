"""On-disk incremental cache for the static analyser.

The cache maps each absolute source path to the per-file outputs of the
two pipeline stages whose work dominates wall-clock time:

* :func:`flowwarden.static._discover_tools_from_parsed`   (tool defs)
* :func:`flowwarden.static._find_trivial_wrappers`        (wrapper map)

…together with the resulting :class:`StaticFlow` records that were
emitted while walking that file's function bodies. Each entry is keyed
on the file's ``(mtime_ns, size)`` pair so the cache invalidates
automatically the moment a developer edits a file.

The cache also stores a single global ``tools_hash`` derived from the
full union of discovered tools. ``StaticFlow`` records depend on the
*global* tool table (a flow's labels are looked up from
``tool_by_name`` at walk time), so cached flows are reusable only while
that table is unchanged. A mismatch forces every file's flows to be
re-walked, but we still skip the (expensive) ``ast.parse`` for files
whose source bytes haven't changed.

The serialized format is :mod:`pickle`. The cache file is treated as a
*hint*: a corrupt or version-incompatible cache is silently ignored
and a fresh one is written on the next run. Callers must therefore
never trust the cache for any *correctness* property — only for
performance.
"""
from __future__ import annotations

import hashlib
import pickle
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from . import StaticFlow, StaticToolDef


# Bumped whenever the on-disk schema changes in an incompatible way.
CACHE_FORMAT_VERSION = 3


@dataclass
class FileCacheEntry:
    """Per-file cached outputs. See module docstring for invariants.

    The cache key is the SHA-256 hex digest of the file's *content bytes*
    rather than ``(mtime_ns, size)``.  Content-hashing is more robust:
    it correctly identifies unchanged files even when timestamps are reset
    (e.g. after a VCS checkout, ``touch``, or copy) and avoids false hits
    when a same-size edit lands within the mtime resolution.
    """

    content_hash: str  # SHA-256 hex digest of the source bytes
    tools: list  # list[StaticToolDef]
    wrappers: dict  # dict[str, str]
    flows: list  # list[StaticFlow]


@dataclass
class StaticCacheState:
    version: int = CACHE_FORMAT_VERSION
    tools_hash: str = ""
    files: dict = field(default_factory=dict)  # dict[str, FileCacheEntry]


class StaticCache:
    """A file-backed cache for the static analysis pipeline.

    Parameters
    ----------
    path
        File path used to persist the cache. The parent directory is
        created on demand. A missing or unreadable file is treated as
        an empty cache.

    Notes
    -----
    The cache is *not* thread-safe; callers running concurrent analyses
    should use distinct cache files (one per worker / one per project).
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._state: StaticCacheState = StaticCacheState()
        self._loaded = False

    # -- public API ---------------------------------------------------

    def load(self) -> StaticCacheState:
        """Read the cache from disk; return a fresh state on any error."""
        if self._loaded:
            return self._state
        self._loaded = True
        try:
            raw = self.path.read_bytes()
        except (FileNotFoundError, OSError):
            return self._state
        try:
            obj = pickle.loads(raw)
        except Exception:
            # Corrupt cache: silently start over. The next save() will
            # overwrite the bad file with a valid one.
            return self._state
        if (
            isinstance(obj, StaticCacheState)
            and obj.version == CACHE_FORMAT_VERSION
        ):
            self._state = obj
        return self._state

    def save(self, state: StaticCacheState) -> None:
        """Persist ``state`` atomically (write-then-rename)."""
        self._state = state
        self._loaded = True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_bytes(pickle.dumps(state, protocol=pickle.HIGHEST_PROTOCOL))
        tmp.replace(self.path)

    def clear(self) -> None:
        """Drop the in-memory state and remove the file if present."""
        self._state = StaticCacheState()
        self._loaded = True
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass

    def get(self, path, content_hash):
        state = self.load()
        entry = state.files.get(str(path))
        if entry is None or entry.content_hash != content_hash:
            return None
        return {"tools": entry.tools, "wrappers": entry.wrappers, "flows": entry.flows}

    def put(self, path, content_hash, result) -> None:
        state = self.load()
        state.files[str(path)] = FileCacheEntry(
            content_hash=content_hash,
            tools=list(result.get("tools", [])),
            wrappers=dict(result.get("wrappers", {})),
            flows=list(result.get("flows", [])),
        )
        self.save(state)

    def invalidate(self, path) -> None:
        state = self.load()
        state.files.pop(str(path), None)
        self.save(state)

    def warm(self, paths) -> None:
        """Pre-populate the cache by parsing each path in *paths*.

        For every path whose content-hash is not already in the cache
        this method reads the file, parses the AST, extracts tool
        definitions, and stores a :class:`FileCacheEntry`.  Subsequent
        calls to :func:`flowwarden.static.analyse_flows` with this cache
        will skip ``ast.parse`` for all pre-warmed files that have not
        changed since the warm call.

        Parameters
        ----------
        paths:
            An iterable of file paths (``str`` or ``Path``-like).  Only
            ``*.py`` files are processed; other paths are silently ignored.

        Notes
        -----
        Flow records are *not* pre-computed here because flows depend on
        the global tool table (built from all files in the root), which
        is not available for an arbitrary subset of paths.  Warming still
        eliminates the dominant cost — repeated ``ast.parse`` — for every
        file in *paths*.
        """
        import ast as _ast
        import hashlib as _hashlib

        state = self.load()
        dirty = False

        for p in paths:
            p = Path(p)
            if p.suffix != ".py":
                continue
            try:
                raw = p.read_bytes()
            except OSError:
                continue
            content_hash = _hashlib.sha256(raw).hexdigest()
            existing = state.files.get(str(p))
            if existing is not None and existing.content_hash == content_hash:
                # Already up-to-date; skip the expensive parse.
                continue
            try:
                text = raw.decode("utf-8", errors="replace")
                tree = _ast.parse(text)
            except SyntaxError:
                continue

            # Import discovery helper lazily to avoid circular imports.
            from . import _module_label_symbols, _discover_tools_in_tree  # type: ignore[attr-defined]

            symbols = _module_label_symbols(tree)
            tools = _discover_tools_in_tree(tree, str(p), symbols)

            state.files[str(p)] = FileCacheEntry(
                content_hash=content_hash,
                tools=tools,
                wrappers={},
                flows=[],  # Populated lazily by analyse_flows.
            )
            dirty = True

        if dirty:
            # Recompute the global tools_hash so that a subsequent call to
            # ``analyse_flows`` with this cache will recognise the warmed flows
            # as still valid (``cache_tools_valid`` depends on this hash matching
            # the one computed from the collected tools).
            all_tools: list = []
            for entry in state.files.values():
                all_tools.extend(entry.tools)
            state.tools_hash = compute_tools_hash(all_tools)
            self.save(state)


def file_content_hash(path: Path) -> str:
    """Return the SHA-256 hex digest of *path*'s bytes.

    Used as the cache key in :class:`FileCacheEntry`.  Content-hashing is
    more robust than ``(mtime_ns, size)``: it correctly identifies
    unchanged files after timestamp resets and avoids false cache hits on
    same-size edits within the mtime resolution.
    """
    return hashlib.sha256(path.read_bytes()).hexdigest()


def file_signature(path: Path) -> tuple[int, int]:
    """Return the (mtime_ns, size) pair — retained for callers that need
    a fast stat-based probe.  The primary cache key is now the content
    hash; see :func:`file_content_hash`.
    """
    st = path.stat()
    return (st.st_mtime_ns, st.st_size)


def compute_tools_hash(tools: list) -> str:
    """A stable hash of the global tool table.

    The hash covers everything that affects flow-level results:
    tool name, returns expression, accepts dict, and the parsed label
    hints. Source-file/line are excluded so a benign formatting edit
    that only shifts line numbers does *not* invalidate flow caches.
    """
    h = hashlib.sha256()
    for t in sorted(tools, key=lambda x: x.name):
        h.update(t.name.encode("utf-8"))
        h.update(b"\x00")
        h.update((t.returns or "").encode("utf-8"))
        h.update(b"\x00")
        for k in sorted(t.accepts):
            h.update(k.encode("utf-8"))
            h.update(b"=")
            h.update(t.accepts[k].encode("utf-8"))
            h.update(b";")
        h.update(b"\x00")
        for hint in t.return_labels:
            h.update(repr(hint).encode("utf-8"))
        h.update(b"\x00")
        for k in sorted(t.accept_labels):
            h.update(k.encode("utf-8"))
            for hint in t.accept_labels[k]:
                h.update(repr(hint).encode("utf-8"))
        h.update(b"\xff")
    return h.hexdigest()


__all__ = [
    "CACHE_FORMAT_VERSION",
    "FileCacheEntry",
    "StaticCacheState",
    "StaticCache",
    "file_content_hash",
    "file_signature",
    "compute_tools_hash",
]


def compute_tools_hash_compat(root: str | Path) -> str:
    root = Path(root)
    h = hashlib.sha256()
    for py in sorted(root.rglob('*.py')):
        h.update(py.read_bytes())
    return h.hexdigest()
