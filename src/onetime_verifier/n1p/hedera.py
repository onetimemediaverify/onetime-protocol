"""Reading a Hedera topic through public mirror nodes: the verifier's ONLY network access.

Used in online mode only; offline mode never constructs a transport and opens no socket.
Every request is an HTTPS GET to a mirror node the trust file lists (``/api/v1``), with a
timeout, an overall deadline, a response-size cap, no credentials, and no redirect to
another host or scheme. Nothing is uploaded: the request names only a topic and a sequence
number. Every answer is parsed strictly and checked here, never believed:

- **Quorum.** Each mirror in the trust file is asked; at least ``quorum`` must answer and
  EVERY answer must be identical (topic, sequence number, consensus timestamp, message bytes,
  running hash and its version, payer). Too few answers -> :class:`MirrorUnavailable`;
  different answers -> :class:`MirrorDisagreement` (someone is wrong and the verifier cannot
  tell who: never a verdict about the file).
- **Running hash (version 3).** The message's running hash must follow from the previous
  message's (or, for sequence 1, from 48 zero bytes), recomputed as Hedera's Java code does:
  SHA-384 over a ``java.io.ObjectOutputStream`` holding the previous running hash (a
  ``byte[]``), ONE block-data record with the version, the payer's shard/realm/num, the
  topic's shard/realm/num, the consensus seconds (long) and nanos (int) and the sequence
  number, then SHA-384(message) as a second ``byte[]`` (its class descriptor a
  back-reference). A mirror therefore cannot change a message's bytes, time, payer or
  position without serving a chain that no longer links (:class:`RunningHashBroken`).

What this is NOT: a cryptographic proof from the Hedera network. Mirrors are not consensus
nodes; agreement shows that several operators serve the same record, and the running hash
shows the served chain is internally consistent. Only consensus-node signatures (record
stream signature files, or block proofs) would be a network proof; this verifier does not
check them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import http.client
import json
import re
import ssl
import struct
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from .topic_keys import TopicKeyError, TopicState, topic_state

DEFAULT_TIMEOUT = 15.0
#: Overall deadline for one request, whatever the server's pace.
DEFAULT_DEADLINE = 30.0
#: A mirror answer for one message or one topic is a few KiB; anything larger is refused.
MAX_RESPONSE_BYTES = 64 * 1024
MAX_REDIRECTS = 3
USER_AGENT = "onetime-verifier (N1-P; read-only)"

RUNNING_HASH_VERSION = 3
GENESIS_RUNNING_HASH = bytes(48)

_ENTITY = re.compile(r"\d{1,9}\.\d{1,9}\.\d{1,12}")
_CONSENSUS = re.compile(r"\d{1,12}\.\d{9}")
_TOPIC = re.compile(r"0\.0\.\d{1,12}")


# -- errors ---------------------------------------------------------------------------------

class TransportError(Exception):
    """The request could not be completed (network, TLS, timeout, size, redirect)."""


class MirrorUnavailable(Exception):
    """Not enough mirror nodes gave a usable answer: retry later; never a verdict."""

    reason = "mirror_unavailable"


class MirrorDisagreement(MirrorUnavailable):
    """Mirror nodes answered differently for the same record."""

    reason = "mirrors_disagree"


class RunningHashBroken(MirrorDisagreement):
    """A served message's running hash does not follow from the previous message's."""

    reason = "running_hash_broken"


# -- transport ------------------------------------------------------------------------------

@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes


class Transport(Protocol):
    """One HTTPS GET. Raises :class:`TransportError` when no response could be obtained."""

    def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse: ...


class _SameOriginRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to the same scheme (https), host and port, at most 3 times."""

    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> urllib.request.Request | None:
        old, new = urlsplit(req.full_url), urlsplit(newurl)
        if new.scheme != "https" or (new.hostname, new.port) != (old.hostname, old.port):
            raise TransportError("the mirror redirected to another host or scheme")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class UrllibTransport:
    """The standard library's HTTPS client: certificate and host name verified (the system's
    default trust store), same-origin redirects only, a per-read timeout and an overall
    deadline, at most ``max_bytes`` read."""

    def __init__(self, *, deadline: float = DEFAULT_DEADLINE,
                 context: ssl.SSLContext | None = None) -> None:
        """``context``: the TLS settings (default: the system's trust store, certificate and
        host name verified). Tests pass a context that trusts a local test certificate."""
        self._deadline = deadline
        context = context or ssl.create_default_context()
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise ValueError("mirror TLS must verify the certificate and the host name")
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context), _SameOriginRedirects())

    def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse:
        if urlsplit(url).scheme != "https":
            raise TransportError("mirror requests use https only")
        # https only (checked above); redirects stay on the same origin (_SameOriginRedirects)
        request = urllib.request.Request(url, method="GET", headers={  # noqa: S310
            "Accept": "application/json", "User-Agent": USER_AGENT})
        stop = time.monotonic() + self._deadline
        try:
            try:
                response = self._opener.open(request, timeout=timeout)
            except urllib.error.HTTPError as answered:
                answered.close()
                return HttpResponse(answered.code, b"")
            with response:
                chunks: list[bytes] = []
                total = 0
                while True:
                    if time.monotonic() > stop:
                        raise TransportError("the mirror did not answer in time")
                    chunk = response.read1(16 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise TransportError("the mirror's answer is too large")
                    chunks.append(chunk)
                return HttpResponse(int(response.status), b"".join(chunks))
        except TransportError:
            raise
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as down:
            raise TransportError(f"mirror unreachable ({type(down).__name__})") from None


class RecordedTransport:
    """Answers from recorded responses, keyed by URL: no socket. A recording is
    ``{"status": int, "body": str}`` or ``{"error": str}`` (the request failed)."""

    def __init__(self, recordings: dict[str, dict[str, Any]]) -> None:
        self.recordings = dict(recordings)
        self.requested: list[str] = []

    def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse:
        self.requested.append(url)
        found = self.recordings.get(url)
        if found is None or "error" in found:
            raise TransportError(str((found or {}).get("error", "no recorded response")))
        body = str(found.get("body", "")).encode("utf-8")
        if len(body) > max_bytes:
            raise TransportError("the mirror's answer is too large")
        return HttpResponse(int(found["status"]), body)


# -- one mirror -----------------------------------------------------------------------------

@dataclass(frozen=True)
class MirrorMessage:
    topic_id: str
    sequence_number: int
    consensus_timestamp: str
    message: bytes
    running_hash: bytes
    running_hash_version: int
    payer_account_id: str

    @property
    def shape(self) -> tuple[Any, ...]:
        return (self.topic_id, self.sequence_number, self.consensus_timestamp, self.message,
                self.running_hash, self.running_hash_version, self.payer_account_id)


def _strict_json(body: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate key")
            out[key] = value
        return out

    def constant(name: str) -> Any:
        raise ValueError(f"constant {name}")

    return json.loads(body.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)


def _b64(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValueError("not base64 text")
    return base64.b64decode(value.encode("ascii"), validate=True)


def parse_message(raw: Any) -> MirrorMessage:
    """One ``/api/v1/topics/{id}/messages/{n}`` record (ValueError when malformed)."""
    if not isinstance(raw, dict):
        raise ValueError("the message record is not an object")
    topic, seq, stamp = raw.get("topic_id"), raw.get("sequence_number"), \
        raw.get("consensus_timestamp")
    payer, version = raw.get("payer_account_id"), raw.get("running_hash_version")
    if not isinstance(topic, str) or _ENTITY.fullmatch(topic) is None \
            or not isinstance(seq, int) or isinstance(seq, bool) or seq < 1 \
            or not isinstance(stamp, str) or _CONSENSUS.fullmatch(stamp) is None \
            or not isinstance(payer, str) or _ENTITY.fullmatch(payer) is None \
            or not isinstance(version, int) or isinstance(version, bool):
        raise ValueError("the message record is malformed")
    try:
        body, running = _b64(raw.get("message")), _b64(raw.get("running_hash"))
    except (ValueError, binascii.Error):
        raise ValueError("the message record's base64 is malformed") from None
    if len(running) != 48:
        raise ValueError("a running hash is 48 bytes")
    return MirrorMessage(topic, seq, stamp, body, running, version, payer)


class MirrorClient:
    """One Hedera mirror node's REST API (``/api/v1``), read-only."""

    def __init__(self, base_url: str, transport: Transport, *, timeout: float = DEFAULT_TIMEOUT,
                 max_bytes: int = MAX_RESPONSE_BYTES) -> None:
        if urlsplit(base_url).scheme != "https":
            raise ValueError("a mirror node is reached over https")
        self.base_url = base_url.rstrip("/")
        self.host = urlsplit(base_url).hostname or ""
        self._transport = transport
        self._timeout = timeout
        self._max_bytes = max_bytes

    def _get(self, path: str) -> Any | None:
        try:
            reply = self._transport.get(self.base_url + path, timeout=self._timeout,
                                        max_bytes=self._max_bytes)
        except TransportError as down:
            raise MirrorUnavailable(f"{self.host}: {down}") from None
        if reply.status == 404:
            return None
        if reply.status != 200:
            raise MirrorUnavailable(f"{self.host}: answered HTTP {reply.status}")
        try:
            return _strict_json(reply.body)
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise MirrorUnavailable(f"{self.host}: the answer is not JSON") from None

    def message(self, topic_id: str, sequence_number: int) -> MirrorMessage | None:
        if _TOPIC.fullmatch(topic_id) is None or sequence_number < 1:
            raise ValueError("not a topic message position")
        raw = self._get(f"/api/v1/topics/{topic_id}/messages/{int(sequence_number)}")
        if raw is None:
            return None
        try:
            found = parse_message(raw)
        except ValueError as bad:
            raise MirrorUnavailable(f"{self.host}: {bad}") from None
        if (found.topic_id, found.sequence_number) != (topic_id, sequence_number):
            raise MirrorUnavailable(f"{self.host}: answered for another topic message")
        return found

    def topic_state(self, topic_id: str) -> TopicState | None:
        if _TOPIC.fullmatch(topic_id) is None:
            raise ValueError("not a topic id")
        raw = self._get(f"/api/v1/topics/{topic_id}")
        if raw is None:
            return None
        try:
            return topic_state(raw)
        except TopicKeyError as bad:
            raise MirrorUnavailable(f"{self.host}: the topic record is malformed: {bad}") \
                from None


# -- the running hash -----------------------------------------------------------------------

# java.io.ObjectOutputStream: magic + version, then a byte[] with its class descriptor
# ("[B", serialVersionUID 0xACF317F8060854E0, SC_SERIALIZABLE, no fields, no superclass).
_STREAM_HEADER = b"\xac\xed\x00\x05"
_BYTE_ARRAY_FIRST = (b"\x75\x72" + struct.pack(">H", 2) + b"[B"
                     + bytes.fromhex("acf317f8060854e0") + b"\x02\x00\x00\x78\x70")
# The second byte[]: TC_ARRAY, then TC_REFERENCE to handle 0x7E0000 (that class descriptor).
_BYTE_ARRAY_AGAIN = b"\x75\x71" + bytes.fromhex("007e0000")


def _entity(value: str) -> tuple[int, int, int]:
    if _ENTITY.fullmatch(value) is None:
        raise ValueError(f"not a Hedera entity id: {value!r}")
    shard, realm, num = value.split(".")
    return int(shard), int(realm), int(num)


def running_hash_v3(previous: bytes, message: MirrorMessage) -> bytes:
    """The topic running hash after ``message``, from the one before it (version 3)."""
    if len(previous) != 48:
        raise ValueError("a running hash is 48 bytes")
    if _CONSENSUS.fullmatch(message.consensus_timestamp) is None:
        raise ValueError("not a consensus timestamp")
    seconds, nanos = message.consensus_timestamp.split(".")
    block = struct.pack(">qqqqqqqqiq", RUNNING_HASH_VERSION,
                        *_entity(message.payer_account_id), *_entity(message.topic_id),
                        int(seconds), int(nanos), int(message.sequence_number))
    digest = hashlib.sha384(bytes(message.message)).digest()
    stream = (_STREAM_HEADER + _BYTE_ARRAY_FIRST + struct.pack(">i", 48) + previous
              + b"\x77" + bytes([len(block)]) + block
              + _BYTE_ARRAY_AGAIN + struct.pack(">i", 48) + digest)
    return hashlib.sha384(stream).digest()


def running_hash_links(previous: MirrorMessage | None, message: MirrorMessage) -> bool:
    """``message``'s running hash follows from ``previous``'s (None: the topic's first)."""
    if message.running_hash_version != RUNNING_HASH_VERSION:
        return False
    if previous is None:
        if message.sequence_number != 1:
            return False
        before = GENESIS_RUNNING_HASH
    else:
        if (previous.topic_id, previous.sequence_number + 1) != (message.topic_id,
                                                                  message.sequence_number) \
                or previous.running_hash_version != RUNNING_HASH_VERSION:
            return False
        before = previous.running_hash
    try:
        return running_hash_v3(before, message) == message.running_hash
    except ValueError:
        return False


# -- the quorum -----------------------------------------------------------------------------

class QuorumReader:
    """Asks every mirror; answers only when at least ``required`` answered and every answer is
    identical. :meth:`linked_message` also checks the running hash against the previous
    message (one more quorum read)."""

    def __init__(self, mirrors: Sequence[MirrorClient], *, required: int) -> None:
        if required < 1 or len(mirrors) < required:
            raise ValueError("a quorum needs at least `required` mirrors")
        self.mirrors = list(mirrors)
        self.required = required

    @property
    def description(self) -> str:
        return (f"{self.required} of {len(self.mirrors)} mirror nodes "
                f"({', '.join(m.host for m in self.mirrors)})")

    def _ask(self, call: Callable[[MirrorClient], Any], shape: Callable[[Any], Any],
             what: str) -> Any:
        answers: list[Any] = []
        failures: list[str] = []
        for mirror in self.mirrors:
            try:
                answers.append(call(mirror))
            except MirrorUnavailable as down:
                failures.append(str(down))
        if len(answers) < self.required:
            raise MirrorUnavailable(f"only {len(answers)} of {len(self.mirrors)} mirror nodes "
                                    f"answered about {what}; {self.required} are required"
                                    + (f" ({'; '.join(failures)})" if failures else ""))
        if len({shape(a) for a in answers}) != 1:
            raise MirrorDisagreement(f"mirror nodes disagree about {what}")
        return answers[0]

    def message(self, topic_id: str, sequence_number: int) -> MirrorMessage | None:
        return self._ask(lambda m: m.message(topic_id, sequence_number),
                         lambda a: None if a is None else a.shape,
                         f"message {sequence_number} of topic {topic_id}")

    def linked_message(self, topic_id: str, sequence_number: int) -> MirrorMessage | None:
        found = self.message(topic_id, sequence_number)
        if found is None:
            return None
        previous = None
        if sequence_number > 1:
            previous = self.message(topic_id, sequence_number - 1)
            if previous is None:
                raise MirrorUnavailable("the previous message is not served, so the running "
                                        "hash cannot be checked")
        if not running_hash_links(previous, found):
            raise RunningHashBroken("the message's running hash does not follow from the "
                                    "previous message's")
        return found

    def topic_state(self, topic_id: str) -> TopicState | None:
        return self._ask(lambda m: m.topic_state(topic_id),
                         lambda a: None if a is None else a.shape, f"topic {topic_id}'s record")


__all__ = ["DEFAULT_TIMEOUT", "GENESIS_RUNNING_HASH", "HttpResponse", "MAX_RESPONSE_BYTES",
           "MirrorClient", "MirrorDisagreement", "MirrorMessage", "MirrorUnavailable",
           "QuorumReader", "RUNNING_HASH_VERSION", "RecordedTransport", "RunningHashBroken",
           "Transport", "TransportError", "UrllibTransport", "parse_message",
           "running_hash_links", "running_hash_v3"]
