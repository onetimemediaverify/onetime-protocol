"""Who could write an anchor: the witness topic's pinned submit-key history.

An anchor carries no OneTime signature. Hedera consensus lets only the holder of a topic's
submit key write to it, so a message is OneTime's exactly when the submit key in force at its
consensus time T was OneTime's. The verifier needs that key AT T, not today's.

What a Hedera mirror node can tell an independent verifier (``GET /api/v1/topics/{id}``): the
topic's CURRENT keys and ``timestamp.from``, the consensus time its current state began (its
creation or its last ConsensusUpdateTopic). Mirrors keep no queryable history of a topic's
keys. Hence the rule, with the trust file's periods ``[from, until)`` (consecutive, oldest
first, only the newest open):

1. ``timestamp.from <= T`` -- the topic has not changed since before the anchor: the CURRENT
   submit key authorized the message. It must be the key the trust pins for the period
   covering T, else the check FAILS (``n1p.topic_key.not_pinned``); a topic with no submit
   key proves nothing about OneTime (``n1p.topic_key.no_submit_key``). Established by
   Hedera's own record.
2. ``timestamp.from > T`` -- the topic changed after the anchor (a rotation, or any update):
   the current state says nothing about T. The key at T is taken from the trust's pinned
   history, and only when the trust's NEWEST period is exactly the state Hedera reports now
   (same key, same ``timestamp.from``, open-ended). Otherwise the result is INDETERMINATE --
   never FAIL -- until the trust material is updated (``changed_after_trust``, or
   ``unknown_at_anchor`` when no period covers T). Established by the trust file, not by
   Hedera: after an in-place key update, the key for earlier anchors rests on the trust
   file's word (observed in OneTime's staging rehearsal; retiring a topic instead of updating
   it keeps every earlier anchor Hedera-established).

A topic's deletion flag is reported but does not change the outcome (messages written before
remain what they were).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

INVALID = "invalid"
UNCONFIRMED = "unconfirmed"

#: Key types as the mirror reports them. ``ProtobufEncoded`` (a threshold key or key list) is
#: compared as the exact bytes the mirror shows.
KEY_TYPES = frozenset({"ED25519", "ECDSA_SECP256K1", "ProtobufEncoded"})
_KEY_HEX = {"ED25519": re.compile(r"[0-9a-f]{64}"),
            "ECDSA_SECP256K1": re.compile(r"(02|03)[0-9a-f]{64}"),
            "ProtobufEncoded": re.compile(r"(?:[0-9a-f]{2}){1,2048}")}
_CONSENSUS = re.compile(r"\d{1,12}\.\d{9}")
_ENTITY = re.compile(r"\d{1,9}\.\d{1,9}\.\d{1,12}")
_PERIOD_FIELDS = {"key_type", "key", "from", "until", "note"}
MAX_PERIODS = 64


class TopicKeyError(ValueError):
    """A submit-key history or a topic record that cannot be read fully."""


def consensus_ns(value: str) -> int:
    """``seconds.nanoseconds`` as an integer count of nanoseconds (exact ordering)."""
    if not isinstance(value, str) or _CONSENSUS.fullmatch(value) is None:
        raise TopicKeyError("not a consensus timestamp (seconds.nanoseconds)")
    seconds, nanos = value.split(".")
    return int(seconds) * 1_000_000_000 + int(nanos)


@dataclass(frozen=True)
class KeyPeriod:
    """One pinned submit key and the consensus times it was in force: ``[start, until)``."""

    key_type: str
    key: str
    start: str
    until: str | None

    def covers(self, instant_ns: int) -> bool:
        return consensus_ns(self.start) <= instant_ns and (
            self.until is None or instant_ns < consensus_ns(self.until))


def parse_periods(raw: Any) -> tuple[KeyPeriod, ...]:
    """Strict: 1 to 64 consecutive periods, oldest first; each ends exactly where the next
    begins; only the newest may be open (``until`` null)."""
    if not isinstance(raw, list) or not raw or len(raw) > MAX_PERIODS:
        raise TopicKeyError("submit_keys must list 1 to 64 periods")
    periods: list[KeyPeriod] = []
    for i, entry in enumerate(raw):
        what = f"submit_keys[{i}]"
        if not isinstance(entry, dict) or set(entry) - _PERIOD_FIELDS \
                or not {"key_type", "key", "from"} <= set(entry):
            raise TopicKeyError(f"{what}: unknown or missing fields")
        kind, key = entry["key_type"], entry["key"]
        if kind not in KEY_TYPES or not isinstance(key, str) \
                or _KEY_HEX[kind].fullmatch(key) is None:
            raise TopicKeyError(f"{what}: not a {kind} key in lowercase hex")
        if "note" in entry and not isinstance(entry["note"], str):
            raise TopicKeyError(f"{what}: note must be text")
        start, until = entry["from"], entry.get("until")
        consensus_ns(start)
        if until is not None and consensus_ns(until) <= consensus_ns(start):
            raise TopicKeyError(f"{what}: until must be after from")
        if periods and periods[-1].until != start:
            raise TopicKeyError(f"{what}: must begin exactly where the previous period ends")
        periods.append(KeyPeriod(kind, key, start, until))
    return tuple(periods)


@dataclass(frozen=True)
class TopicState:
    """The topic's current record, as a mirror reports it."""

    topic_id: str
    submit_key: tuple[str, str] | None
    admin_key: tuple[str, str] | None
    state_from: str
    deleted: bool

    @property
    def shape(self) -> tuple[Any, ...]:
        return (self.topic_id, self.submit_key, self.admin_key, self.state_from, self.deleted)


def _key(raw: Any, what: str) -> tuple[str, str] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or raw.get("_type") not in KEY_TYPES \
            or not isinstance(raw.get("key"), str):
        raise TopicKeyError(f"the topic's {what} is not a key this verifier knows")
    kind, key = str(raw["_type"]), str(raw["key"]).lower()
    if _KEY_HEX[kind].fullmatch(key) is None:
        raise TopicKeyError(f"the topic's {what} is not {kind} hex")
    return kind, key


def topic_state(raw: Any) -> TopicState:
    """Parse a mirror's ``/api/v1/topics/{id}`` record (TopicKeyError when malformed)."""
    if not isinstance(raw, dict):
        raise TopicKeyError("the topic record is not an object")
    topic_id, stamp = raw.get("topic_id"), raw.get("timestamp")
    if not isinstance(topic_id, str) or _ENTITY.fullmatch(topic_id) is None:
        raise TopicKeyError("the topic record names no topic")
    if not isinstance(stamp, dict) or not isinstance(stamp.get("from"), str):
        raise TopicKeyError("the topic record has no state start (timestamp.from)")
    consensus_ns(stamp["from"])
    deleted = raw.get("deleted", False)
    if deleted is None:
        deleted = False
    if not isinstance(deleted, bool):
        raise TopicKeyError("the topic record's deleted flag is not a boolean")
    return TopicState(topic_id, _key(raw.get("submit_key"), "submit key"),
                      _key(raw.get("admin_key"), "admin key"), stamp["from"], deleted)


@dataclass(frozen=True)
class KeyCheck:
    """``status`` None when established; ``established_by`` says how."""

    status: str | None
    reason: str | None = None
    established_by: str | None = None      # "hedera" (case 1) or "trust" (case 2)
    period: int | None = None


def check(periods: Sequence[KeyPeriod], state: TopicState, *, topic_id: str,
          consensus_timestamp: str) -> KeyCheck:
    """Was the message written on ``topic_id`` at ``consensus_timestamp`` authorized by a
    submit key the trust pins for that instant, given the topic's current ``state``?"""
    if state.topic_id != topic_id:
        return KeyCheck(INVALID, "wrong_topic_record")
    t = consensus_ns(consensus_timestamp)
    since = consensus_ns(state.state_from)
    index = next((i for i, p in enumerate(periods) if p.covers(t)), None)
    if since <= t:
        if state.submit_key is None:
            return KeyCheck(INVALID, "no_submit_key")
        if index is None or (periods[index].key_type, periods[index].key) != state.submit_key:
            return KeyCheck(INVALID, "not_pinned")
        return KeyCheck(None, established_by="hedera", period=index)
    newest = periods[-1] if periods else None
    if newest is None or newest.until is not None or newest.start != state.state_from \
            or (newest.key_type, newest.key) != state.submit_key:
        return KeyCheck(UNCONFIRMED, "changed_after_trust")
    if index is None:
        return KeyCheck(UNCONFIRMED, "unknown_at_anchor")
    return KeyCheck(None, established_by="trust", period=index)


__all__ = ["INVALID", "KEY_TYPES", "KeyCheck", "KeyPeriod", "TopicKeyError", "TopicState",
           "UNCONFIRMED", "check", "consensus_ns", "parse_periods", "topic_state"]
