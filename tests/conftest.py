"""Shared test configuration.

Every test runs offline: a guard replaces ``socket.socket`` for the whole session, so any
attempt to open a network connection fails the test that made it. Tests that exercise the
optional online mode inject a fake transport instead of touching the network.
"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "test-vectors"


class NetworkAccessError(AssertionError):
    pass


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise NetworkAccessError("a test tried to open a network connection")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


@pytest.fixture
def vectors() -> Path:
    return VECTORS
