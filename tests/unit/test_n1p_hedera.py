"""The mirror reader: HTTPS transport limits, strict answers, quorum, running-hash link, and
the rule that offline verification opens no socket."""

from __future__ import annotations

import datetime as dt
import email.message
import http.client
import io
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from onetime_verifier.n1p import hedera, parse_n1p_trust, verify_n1p
from onetime_verifier.n1p.hedera import (
    MirrorClient,
    MirrorDisagreement,
    MirrorUnavailable,
    QuorumReader,
    RecordedTransport,
    RunningHashBroken,
    TransportError,
    UrllibTransport,
)

VECTORS = Path(__file__).resolve().parents[2] / "test-vectors" / "n1p"
BASE = json.loads((VECTORS / "recordings" / "base.json").read_text(encoding="utf-8"))
TOPIC = "0.0.7000001"
A, B = "https://mirror-a.n1p.test", "https://mirror-b.n1p.test"


def _clients(recordings: dict[str, Any]) -> list[MirrorClient]:
    transport = RecordedTransport(recordings)
    return [MirrorClient(A, transport), MirrorClient(B, transport)]


# -- one mirror -----------------------------------------------------------------------------

def test_a_mirror_answer_is_read_strictly() -> None:
    a = _clients(BASE)[0]
    found = a.message(TOPIC, 2)
    assert found is not None and found.sequence_number == 2 and len(found.running_hash) == 48
    assert a.topic_state(TOPIC) is not None
    url = f"{A}/api/v1/topics/{TOPIC}/messages/2"
    body = json.loads(BASE[url]["body"])

    def serve(value: Any, status: int = 200) -> MirrorClient:
        return MirrorClient(A, RecordedTransport({url: {"status": status, "body": value}}))

    assert serve("", 404).message(TOPIC, 2) is None
    for broken in (json.dumps({**body, "sequence_number": 3}),            # another message
                   json.dumps({**body, "topic_id": "0.0.7000002"}),
                   json.dumps({**body, "message": "%%%"}),
                   '{"a":1,"a":2}', "NaN", "<html>", json.dumps([body])):
        with pytest.raises(MirrorUnavailable):
            serve(broken).message(TOPIC, 2)
    for status in (301, 429, 500, 503):
        with pytest.raises(MirrorUnavailable, match=str(status)):
            serve("", status).message(TOPIC, 2)
    with pytest.raises(ValueError):
        a.message("0.0.1/../x", 1)
    with pytest.raises(ValueError):
        MirrorClient("http://mirror-a.n1p.test", RecordedTransport({}))


def test_the_recorded_transport_enforces_the_size_cap() -> None:
    url = f"{A}/api/v1/topics/{TOPIC}"
    big = RecordedTransport({url: {"status": 200, "body": "x" * (hedera.MAX_RESPONSE_BYTES + 1)}})
    with pytest.raises(MirrorUnavailable, match="too large"):
        MirrorClient(A, big).topic_state(TOPIC)


# -- the quorum -----------------------------------------------------------------------------

def test_the_quorum_needs_identical_answers() -> None:
    reader = QuorumReader(_clients(BASE), required=2)
    assert reader.linked_message(TOPIC, 3) is not None
    assert reader.linked_message(TOPIC, 1) is not None          # links to the genesis hash
    assert reader.linked_message(TOPIC, 99) is None              # both say "not found"
    assert "2 of 2 mirror nodes" in reader.description
    split = dict(BASE)
    split[f"{B}/api/v1/topics/{TOPIC}/messages/3"] = BASE[f"{A}/api/v1/topics/{TOPIC}/messages/2"]
    with pytest.raises(MirrorUnavailable):          # B answers for another message: B failed
        QuorumReader(_clients(split), required=2).message(TOPIC, 3)
    assert QuorumReader(_clients(split), required=1).message(TOPIC, 3) is not None
    found_by_one = dict(BASE)
    found_by_one[f"{B}/api/v1/topics/{TOPIC}/messages/3"] = {"status": 404, "body": ""}
    with pytest.raises(MirrorDisagreement):         # one has it, one does not
        QuorumReader(_clients(found_by_one), required=1).message(TOPIC, 3)
    with pytest.raises(ValueError):
        QuorumReader(_clients(BASE), required=3)


def test_the_running_hash_is_required_to_link() -> None:
    broken = json.loads((VECTORS / "recordings" / "running-hash-broken.json").read_text(
        encoding="utf-8"))
    reader = QuorumReader(_clients(broken), required=2)
    assert reader.message(TOPIC, 2) is not None                 # the mirrors agree...
    with pytest.raises(RunningHashBroken):                     # ...on a chain that breaks
        reader.linked_message(TOPIC, 2)


# -- the HTTPS transport (no socket: the opener is replaced) ----------------------------------

class _Response:
    def __init__(self, status: int, body: bytes, *, slow: bool = False) -> None:
        self.status, self._body, self._slow = status, body, slow

    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *args: Any) -> None:
        pass

    def read1(self, n: int) -> bytes:
        if self._slow:
            time.sleep(0.02)
            return b"x"
        chunk, self._body = self._body[:n], self._body[n:]
        return chunk


class _Opener:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float) -> Any:
        self.requests.append(request)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


def _transport(outcome: Any, deadline: float = 30.0) -> tuple[UrllibTransport, _Opener]:
    transport = UrllibTransport(deadline=deadline)
    opener = _Opener(outcome)
    transport._opener = opener  # type: ignore[assignment]
    return transport, opener


def test_the_https_transport_reads_bounded_answers() -> None:
    url = "https://mirror-a.n1p.test/api/v1/topics/0.0.7000001"
    transport, opener = _transport(_Response(200, b'{"a":1}'))
    assert transport.get(url, timeout=5, max_bytes=100) == hedera.HttpResponse(200, b'{"a":1}')
    sent = opener.requests[0]
    assert sent.get_method() == "GET" and sent.data is None
    assert sent.get_header("Accept") == "application/json"
    assert set(sent.headers) == {"Accept", "User-agent"}          # no credential, no cookie
    with pytest.raises(TransportError, match="too large"):
        _transport(_Response(200, b"x" * 5000))[0].get(url, timeout=5, max_bytes=1000)
    with pytest.raises(TransportError, match="in time"):
        _transport(_Response(200, b"", slow=True), deadline=0.2)[0].get(url, timeout=5,
                                                                       max_bytes=10_000)
    gone = urllib.error.HTTPError(url, 404, "Not Found", email.message.Message(),
                                  io.BytesIO(b"{}"))
    assert _transport(gone)[0].get(url, timeout=5, max_bytes=10).status == 404
    for failure in (urllib.error.URLError("refused"), TimeoutError(), ssl.SSLError(),
                    ConnectionResetError(), http.client.IncompleteRead(b"")):
        with pytest.raises(TransportError, match="unreachable"):
            _transport(failure)[0].get(url, timeout=5, max_bytes=10)
    with pytest.raises(TransportError, match="https only"):
        transport.get("http://mirror-a.n1p.test/x", timeout=5, max_bytes=10)


def test_redirects_stay_on_the_same_origin() -> None:
    handler = hedera._SameOriginRedirects()
    request = urllib.request.Request("https://mirror-a.n1p.test/api/v1/topics/0.0.7000001")
    followed = handler.redirect_request(request, None, 302, "Found", email.message.Message(),
                                        "https://mirror-a.n1p.test/api/v1/topics/0.0.7000001/")
    assert followed is not None and followed.full_url.startswith("https://mirror-a.n1p.test/")
    for elsewhere in ("https://mirror-b.n1p.test/x", "http://mirror-a.n1p.test/x",
                      "https://mirror-a.n1p.test:8443/x", "file:///etc/passwd",
                      "ftp://mirror-a.n1p.test/x"):
        with pytest.raises(TransportError, match="another host"):
            handler.redirect_request(request, None, 302, "Found", email.message.Message(),
                                     elsewhere)
    assert handler.max_redirections == hedera.MAX_REDIRECTS


def test_mirror_tls_always_verifies() -> None:
    unverified = ssl.create_default_context()
    unverified.check_hostname = False
    unverified.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError):
        UrllibTransport(context=unverified)


# -- offline means no socket ------------------------------------------------------------------

def test_offline_and_untrusted_verification_open_no_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    package = (VECTORS / "packages" / "v2-leaf2.json").read_bytes()
    store = (VECTORS / "stores" / "store-2.bin").read_bytes()
    trust = parse_n1p_trust(json.loads((VECTORS / "trust" / "base-TEST-ONLY.json").read_text(
        encoding="utf-8")))
    now = dt.datetime(2026, 12, 12, tzinfo=dt.UTC)
    offline = verify_n1p(package, store, trust, now=now, online=False)       # default transport
    assert [c.status.value for c in offline.checks if c.id == "n1p.anchor"] == ["NOT_CHECKED"]
    untrusted = verify_n1p(package, store, None, now=now, online=True)
    anchor = next(c for c in untrusted.checks if c.id == "n1p.anchor")
    assert anchor.status.value == "UNSUPPORTED" and "not deployed" in anchor.summary


def test_times_must_be_timezone_aware() -> None:
    with pytest.raises(ValueError):
        verify_n1p(b"{}", b"x", None, now=dt.datetime(2026, 12, 12), online=False)
