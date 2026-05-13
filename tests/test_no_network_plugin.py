"""Tests for the no-network pytest plugin (Step 44 of ``100_STEPS.md``).

These tests exercise the plugin from the *outside*: they confirm that

* by default, opening an outbound socket fails with
  :class:`tests._plugins.no_network.NetworkAccessDeniedError`,
* loopback connections are *not* blocked (so internal subprocess HTTP
  servers continue to work),
* the ``@pytest.mark.allow_network`` marker restores normal sockets for a
  single test, and
* the guard sits below ``urllib`` / high-level HTTP clients (so that a
  test that accidentally imports ``openai`` and calls ``client.chat...``
  still cannot exfiltrate to the network).
"""

from __future__ import annotations

import socket
import urllib.error
import urllib.request

import pytest

from _flowwarden_no_network_plugin import (  # type: ignore[import-not-found]
    NetworkAccessDeniedError,
    is_network_blocked,
)


def test_guard_is_active_by_default() -> None:
    assert is_network_blocked() is True


def test_outbound_socket_connect_is_blocked() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(NetworkAccessDeniedError) as excinfo:
            # ``example.com`` is an IANA-reserved illustrative name. We
            # never actually leave the box because the guard intercepts
            # the call before any packet is sent.
            s.connect(("example.com", 80))
    finally:
        s.close()
    # The exception must subclass ``OSError`` so that high-level HTTP
    # clients catch it as "the network is unavailable" rather than
    # propagating an unexpected ``RuntimeError``.
    assert isinstance(excinfo.value, OSError)
    assert "example.com" in str(excinfo.value)


def test_create_connection_is_blocked() -> None:
    with pytest.raises(NetworkAccessDeniedError):
        socket.create_connection(("api.openai.com", 443), timeout=0.1)


def test_getaddrinfo_for_remote_host_is_blocked() -> None:
    # We must fail closed *before* a DNS query leaks the hostname.
    with pytest.raises(NetworkAccessDeniedError):
        socket.getaddrinfo("api.anthropic.com", 443)


def test_high_level_http_client_is_blocked() -> None:
    # ``urllib.request`` is the most common transport buried inside SDKs
    # that don't declare ``httpx`` / ``requests`` as a hard dependency.
    # The error raised by the guard must reach the caller as a normal
    # ``URLError`` (which wraps the underlying ``OSError``), not as
    # something exotic.
    with pytest.raises((urllib.error.URLError, NetworkAccessDeniedError)):
        urllib.request.urlopen(
            "http://huggingface.co/", timeout=0.1
        )  # noqa: S310 - intentional: this MUST fail


def test_loopback_is_allowed() -> None:
    # Bind a transient loopback server and confirm we can connect to it.
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            client.settimeout(1.0)
            client.connect(("127.0.0.1", port))
            conn, _ = server.accept()
            conn.close()
        finally:
            client.close()
    finally:
        server.close()


def test_loopback_getaddrinfo_is_allowed() -> None:
    # We need ``getaddrinfo("localhost")`` to keep working so that
    # in-process servers can bind on a name rather than an IP.
    infos = socket.getaddrinfo("localhost", 0, type=socket.SOCK_STREAM)
    assert infos, "expected at least one loopback addrinfo result"


@pytest.mark.allow_network
def test_marker_disables_guard_for_one_test() -> None:
    # Inside an ``allow_network``-marked test the guard is temporarily
    # restored to the original ``socket`` implementation. We don't
    # actually open a remote socket here (the test environment may have
    # no network) — we just assert that the guard's flag has been
    # cleared for the duration of this call.
    assert is_network_blocked() is False


def test_guard_restored_after_marker_test() -> None:
    # And after the marked test runs, the guard is reinstalled for the
    # remainder of the session.
    assert is_network_blocked() is True


@pytest.mark.online
def test_online_marker_disables_guard() -> None:
    # Tests marked ``online`` opt out of the no-network guard so that
    # --run-online tests can reach real APIs.  We don't actually open a
    # remote socket here — just confirm the guard flag is cleared.
    assert is_network_blocked() is False


def test_guard_restored_after_online_test() -> None:
    # After an ``online``-marked test completes the guard is reinstalled.
    assert is_network_blocked() is True
