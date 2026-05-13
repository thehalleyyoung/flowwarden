"""No-network pytest plugin for the flowwarden test suite.

Implements **step 44** of ``100_STEPS.md``:

    Add a no-network test plugin. Unit tests must never call OpenAI,
    Anthropic, or embedding APIs; recorded traces live in corpora.

Design
------

By default, every test session run from this repository is executed with
outbound network access disabled at the ``socket`` layer. Any attempt to
open a non-loopback TCP/UDP connection — including the transport layer
inside ``openai``, ``anthropic``, ``httpx``, ``requests``, ``urllib``,
``sentence-transformers``, ``huggingface_hub``, etc. — raises
:class:`NetworkAccessDeniedError`, which subclasses
:class:`OSError` so it is observed by client libraries the same way an
unreachable host would be.

The plugin is **self-contained**: it deliberately does not depend on the
optional ``pytest-socket`` extra so that ``pytest`` works on a minimal
``pip install -e .`` without the ``[dev]`` extras. If
``pytest-socket`` *is* installed it is used as an additional defensive
layer; otherwise we install our own ``socket`` shims.

Loopback (``127.0.0.1``, ``::1``, ``localhost``) is permitted because
several internal tests bind ephemeral ports for their own subprocess
HTTP servers (e.g. the future ``flowwarden-proxy`` smoke tests). UNIX
domain sockets are permitted because they are a local IPC primitive.

Opting in
---------

Tests that *intentionally* need real network access — typically nothing
in this repo today, but kept as a forward-compatible escape hatch for
optional integration suites — can opt back in with::

    @pytest.mark.allow_network
    def test_with_real_network(): ...

Or, for a whole module::

    pytestmark = pytest.mark.allow_network

The marker is registered with pytest in :func:`pytest_configure` so
``--strict-markers`` accepts it.

Environment overrides
---------------------

* ``FW_TESTS_ALLOW_NETWORK=1`` — disable the guard for the whole
  session. Intended for local debugging only; CI must never set this.
* ``FW_TESTS_NETWORK_REPORT=1`` — when network access is denied, print
  a short stack frame summary instead of just the exception, to help
  identify which dependency reached for the wire.
"""

from __future__ import annotations

import os
import socket as _socket
import sys
import traceback
from typing import Any, Iterable

import pytest

__all__ = [
    "NetworkAccessDeniedError",
    "is_network_blocked",
    "pytest_configure",
    "pytest_collection_modifyitems",
]


_ALLOW_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "",
        None,
    }
)

# Sentinel attribute names installed on the ``socket`` module so we can
# undo our patches cleanly and so we can detect whether we are already
# active (e.g. when an inner pytest invocation runs in the same process).
_PATCH_FLAG = "_flowwarden_no_network_active"
_ORIGINALS_FLAG = "_flowwarden_no_network_originals"


class NetworkAccessDeniedError(OSError):
    """Raised when a test attempts a non-loopback network operation.

    Subclasses :class:`OSError` so that user code which catches
    ``ConnectionError`` / ``OSError`` / ``socket.error`` (the bases
    libraries use for "the network is gone") gets a recognizable failure
    rather than an opaque ``RuntimeError``.
    """

    # POSIX ``ENETDOWN`` (50) is the closest existing errno; ``EACCES``
    # (13) is what callers tend to surface for "denied by policy". We
    # pick ``EACCES`` because it most clearly signals a *policy* refusal
    # rather than a transient network outage.
    _ERRNO = 13

    def __init__(self, target: str, op: str = "connect") -> None:
        msg = (
            f"flowwarden no-network test plugin denied {op}() to {target!r}. "
            "Tests must never call OpenAI, Anthropic, or embedding APIs; "
            "recorded traces live in benchmarks/. Mark the test with "
            "``@pytest.mark.allow_network`` if it genuinely needs the network."
        )
        super().__init__(self._ERRNO, msg)
        self.target = target
        self.op = op


def _host_is_loopback(host: Any) -> bool:
    if host is None:
        return True
    if isinstance(host, bytes):
        try:
            host = host.decode("ascii")
        except UnicodeDecodeError:
            return False
    if not isinstance(host, str):
        return False
    h = host.strip().lower()
    if h in _ALLOW_HOSTS:
        return True
    if h.startswith("127.") or h.startswith("::ffff:127."):
        return True
    return False


def _maybe_report(target: str, op: str) -> None:
    if os.environ.get("FW_TESTS_NETWORK_REPORT") in ("1", "true", "yes"):
        # Emit a compressed traceback to ``stderr``. We deliberately
        # avoid ``warnings.warn`` because the suite is configured with
        # ``filterwarnings = ["error"]`` and we don't want a *report*
        # to override the actual ``OSError`` being raised.
        sys.stderr.write(
            f"\n[no-network] denied {op}() to {target!r} from:\n"
        )
        traceback.print_stack(file=sys.stderr)


def _make_guarded_socket(orig_socket_cls: type) -> type:
    """Build a ``socket.socket`` subclass that vetoes non-loopback connects."""

    class _GuardedSocket(orig_socket_cls):  # type: ignore[misc, valid-type]
        def connect(self, address: Any) -> None:  # type: ignore[override]
            host = _extract_host(address)
            if not _host_is_loopback(host):
                target = repr(address)
                _maybe_report(target, "socket.connect")
                raise NetworkAccessDeniedError(target, "socket.connect")
            return super().connect(address)

        def connect_ex(self, address: Any) -> int:  # type: ignore[override]
            host = _extract_host(address)
            if not _host_is_loopback(host):
                target = repr(address)
                _maybe_report(target, "socket.connect_ex")
                # ``connect_ex`` returns an errno on failure rather than
                # raising. Returning ``EACCES`` keeps the library API
                # contract while still failing loudly.
                return NetworkAccessDeniedError._ERRNO
            return super().connect_ex(address)

    _GuardedSocket.__name__ = "FlowwardenGuardedSocket"
    _GuardedSocket.__qualname__ = "FlowwardenGuardedSocket"
    return _GuardedSocket


def _extract_host(address: Any) -> Any:
    """Pull the host component out of the heterogeneous ``socket`` address tuple."""
    if isinstance(address, tuple) and address:
        return address[0]
    return address


def _guarded_create_connection(
    address: Any,
    timeout: Any = _socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
    source_address: Any = None,
    *args: Any,
    **kwargs: Any,
):
    host = _extract_host(address)
    if not _host_is_loopback(host):
        _maybe_report(repr(address), "socket.create_connection")
        raise NetworkAccessDeniedError(repr(address), "socket.create_connection")
    originals = getattr(_socket, _ORIGINALS_FLAG, None)
    if originals is None:  # pragma: no cover - defensive
        return _socket._real_create_connection(  # type: ignore[attr-defined]
            address, timeout, source_address, *args, **kwargs
        )
    return originals["create_connection"](
        address, timeout, source_address, *args, **kwargs
    )


def _guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any):
    # Allow address resolution for loopback names so that loopback servers
    # can still bind; fail closed for everything else *before* a DNS query
    # leaves the box. We don't want to leak hostnames over UDP/53 either.
    if not _host_is_loopback(host):
        _maybe_report(repr(host), "socket.getaddrinfo")
        raise NetworkAccessDeniedError(repr(host), "socket.getaddrinfo")
    originals = getattr(_socket, _ORIGINALS_FLAG, None)
    if originals is None:  # pragma: no cover - defensive
        # Should never hit this branch because we install originals before
        # patching, but fall back to a synthesized loopback record.
        return [
            (
                _socket.AF_INET,
                _socket.SOCK_STREAM,
                0,
                "",
                ("127.0.0.1", args[0] if args else 0),
            )
        ]
    return originals["getaddrinfo"](host, *args, **kwargs)


def _install_patches() -> None:
    if getattr(_socket, _PATCH_FLAG, False):
        return
    originals = {
        "socket": _socket.socket,
        "create_connection": _socket.create_connection,
        "getaddrinfo": _socket.getaddrinfo,
    }
    setattr(_socket, _ORIGINALS_FLAG, originals)
    setattr(_socket, _PATCH_FLAG, True)
    _socket.socket = _make_guarded_socket(originals["socket"])  # type: ignore[assignment]
    _socket.create_connection = _guarded_create_connection  # type: ignore[assignment]
    _socket.getaddrinfo = _guarded_getaddrinfo  # type: ignore[assignment]


def _remove_patches() -> None:
    originals = getattr(_socket, _ORIGINALS_FLAG, None)
    if not originals:
        return
    _socket.socket = originals["socket"]  # type: ignore[assignment]
    _socket.create_connection = originals["create_connection"]  # type: ignore[assignment]
    _socket.getaddrinfo = originals["getaddrinfo"]  # type: ignore[assignment]
    delattr(_socket, _ORIGINALS_FLAG)
    delattr(_socket, _PATCH_FLAG)


def is_network_blocked() -> bool:
    """Return True if the no-network guard is currently active.

    Checks both the sentinel flag AND whether ``socket.socket`` is still our
    guarded class.  Third-party plugins (e.g. pytest-socket) may restore
    ``socket.socket`` without clearing our flag *or* restoring the other
    patched callables (``create_connection``, ``getaddrinfo``).  We detect
    this partial-restore state and clean up the stale sentinels so that a
    subsequent :func:`_install_patches` call does not accidentally store our
    own guarded functions as the "originals", which would cause infinite
    recursion.
    """
    if not bool(getattr(_socket, _PATCH_FLAG, False)):
        return False
    # Cross-check: if the flag is set but socket.socket was replaced underneath
    # us (e.g. by pytest-socket's teardown), treat the guard as inactive.
    originals = getattr(_socket, _ORIGINALS_FLAG, None)
    if originals is not None and _socket.socket is originals["socket"]:
        # Flag is set but socket.socket was restored to original — stale state.
        # Also restore create_connection and getaddrinfo so _install_patches()
        # captures the real originals (not our own guarded functions).
        _socket.create_connection = originals["create_connection"]
        _socket.getaddrinfo = originals["getaddrinfo"]
        try:
            delattr(_socket, _ORIGINALS_FLAG)
        except AttributeError:
            pass
        try:
            delattr(_socket, _PATCH_FLAG)
        except AttributeError:
            pass
        return False
    return True


# ---------------------------------------------------------------------------
# pytest hooks
# ---------------------------------------------------------------------------


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "allow_network: opt this test out of the no-network guard "
        "(see tests/_plugins/no_network.py).",
    )
    # Backwards-compat alias mirroring pytest-socket's own marker name so
    # tests are portable to / from that plugin.
    config.addinivalue_line(
        "markers",
        "enable_socket: alias of ``allow_network``; allow real outbound "
        "sockets for this test.",
    )

    if os.environ.get("FW_TESTS_ALLOW_NETWORK") in ("1", "true", "yes"):
        return
    _install_patches()


def pytest_runtest_setup(item: pytest.Item) -> None:
    """Re-install patches if a third-party plugin (e.g. pytest-socket) removed
    them during a previous test's teardown phase.

    pytest-socket's ``pytest_runtest_teardown`` hook restores
    ``socket.socket`` to the original class it captured at import time,
    which undoes our session-level patches.  By re-installing at the *start*
    of each test (before any per-test fixture runs) we guarantee the guard is
    always active for non-``allow_network`` tests even when pytest-socket is
    installed alongside this plugin.
    """
    if os.environ.get("FW_TESTS_ALLOW_NETWORK") in ("1", "true", "yes"):
        return
    if not is_network_blocked():
        _install_patches()


def pytest_unconfigure(config: pytest.Config) -> None:  # pragma: no cover - cleanup
    _remove_patches()


def _has_marker(item: pytest.Item, *names: str) -> bool:
    for name in names:
        if item.get_closest_marker(name) is not None:
            return True
    return False


@pytest.fixture(autouse=True)
def _no_network_per_test(request: pytest.FixtureRequest) -> Iterable[None]:
    """Per-test scope guard.

    The session-level patches handle the common case. This fixture handles
    the per-test opt-out: if a test is marked ``allow_network`` /
    ``enable_socket`` we transparently restore the originals for the
    duration of that one test.
    """

    item = request.node
    if not isinstance(item, pytest.Item):
        yield
        return

    # ``online`` tests need real network access when opted in (--run-online /
    # FLOWWARDEN_RUN_ONLINE=1).  ``allow_network`` / ``enable_socket`` are the
    # unconditional opt-out markers (for loopback-only or stub tests that
    # intentionally exercise the guard).
    if _has_marker(item, "allow_network", "enable_socket", "online"):
        was_blocked = is_network_blocked()
        if was_blocked:
            _remove_patches()
        try:
            yield
        finally:
            if was_blocked:
                _install_patches()
    else:
        yield


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Stable hook for future "no test should be allow_network" enforcement.

    Today this is a no-op. The hook exists so that a future PR can flip
    the policy to *deny* the marker entirely (and force any integration
    suite that needs real network to live in its own out-of-tree
    runner) without needing a second hook registration.
    """
    return None
