"""The submit-key period rule and the ``n1p`` trust section.

The decision table is the one OneTime's own N1-P implementation is tested against, ported
with this verifier's reason names.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from onetime_verifier.n1p import parse_n1p_trust
from onetime_verifier.n1p import topic_keys as tk
from onetime_verifier.n1p.trust import N1PTrustError

TOPIC = "0.0.7000001"
KEY_A, KEY_B = "5e" * 32, "b7" * 32
BASE_TRUST = json.loads((Path(__file__).resolve().parents[2] / "test-vectors" / "n1p" / "trust"
                         / "base-TEST-ONLY.json").read_text(encoding="utf-8"))


def _period(key: str, start: str, until: str | None = None, key_type: str = "ED25519") -> dict:
    return {"key_type": key_type, "key": key, "from": start, "until": until}


def test_the_decision_table() -> None:
    a, b = ("ED25519", KEY_A), ("ED25519", KEY_B)
    t0, rot, t1 = "1000.000000000", "2000.000000000", "3000.000000000"
    history = tk.parse_periods([_period(a[1], t0, rot), _period(b[1], rot)])

    def state(key: tuple[str, str] | None, since: str) -> tk.TopicState:
        return tk.TopicState(TOPIC, key, None, since, False)

    def at(stamp: str, s: tk.TopicState) -> tk.KeyCheck:
        return tk.check(history, s, topic_id=TOPIC, consensus_timestamp=stamp)

    assert at("1500.000000000", state(b, rot)) == tk.KeyCheck(None, None, "trust", 0)
    assert at(t1, state(b, rot)) == tk.KeyCheck(None, None, "hedera", 1)
    assert at(rot, state(b, rot)).established_by == "hedera"          # the rotation instant
    assert at("1999.999999999", state(b, rot)).period == 0             # one ns before
    assert at("999.000000000", state(b, rot)) == tk.KeyCheck(tk.UNCONFIRMED,
                                                              "unknown_at_anchor")
    assert at(t1, state(a, rot)) == tk.KeyCheck(tk.INVALID, "not_pinned")
    assert at("1500.000000000", state(b, "2500.000000000")) == tk.KeyCheck(
        tk.UNCONFIRMED, "changed_after_trust")
    assert at(t1, tk.TopicState("0.0.1", b, None, rot, False)).reason == "wrong_topic_record"
    assert at(t1, state(None, rot)) == tk.KeyCheck(tk.INVALID, "no_submit_key")
    # a deleted topic: messages written before it stay what they were
    assert at(t1, tk.TopicState(TOPIC, b, None, rot, True)).status is None


def test_a_change_the_trust_does_not_pin_is_never_invalid() -> None:
    history = tk.parse_periods([_period(KEY_A, "1000.000000000")])
    for key in (("ED25519", KEY_A), ("ED25519", KEY_B), None):
        moved = tk.TopicState(TOPIC, key, None, "5000.000000000", False)
        out = tk.check(history, moved, topic_id=TOPIC, consensus_timestamp="2000.000000000")
        assert out.status == tk.UNCONFIRMED


@pytest.mark.parametrize("periods, why", [
    ([], "1 to 64"),
    ([_period(KEY_A, "1.000000000", "1.000000000")], "after from"),
    ([_period(KEY_A, "1.000000000"), _period(KEY_B, "2.000000000")], "previous"),
    ([_period(KEY_A, "1.000000000", "3.000000000"), _period(KEY_B, "2.000000000")], "previous"),
    ([_period(KEY_A.upper(), "1.000000000")], "hex"),
    ([_period("ab" * 31, "1.000000000")], "hex"),
    ([_period("02" + "ab" * 32, "1.000000000", key_type="ECDSA_SECP256K1"),
      _period(KEY_A, "1.5", None)], "consensus"),
    ([{**_period(KEY_A, "1.000000000"), "extra": 1}], "fields"),
    ([_period(KEY_A, "1.000000000", key_type="RSA")], "hex"),
    ([_period(KEY_A, "1.000000000\n")], "consensus"),
    ([_period(KEY_A, f"{i}.000000000", f"{i + 1}.000000000") for i in range(1, 66)], "1 to 64"),
])
def test_a_malformed_history_is_refused(periods: list, why: str) -> None:
    with pytest.raises(tk.TopicKeyError, match=why):
        tk.parse_periods(periods)


def test_a_topic_record_is_parsed_strictly() -> None:
    record = {"topic_id": TOPIC, "timestamp": {"from": "1.000000000", "to": None},
              "submit_key": {"_type": "ED25519", "key": KEY_A.upper()},
              "admin_key": None, "deleted": False, "memo": "x"}
    state = tk.topic_state(record)
    assert state.submit_key == ("ED25519", KEY_A) and state.admin_key is None
    broken: Any
    for broken in ({**record, "timestamp": {"from": "yesterday"}},
                   {**record, "topic_id": "0.0.x"}, {**record, "deleted": "no"},
                   {**record, "submit_key": {"_type": "RSA", "key": "ab"}},
                   {**record, "submit_key": {"_type": "ED25519", "key": "ab"}}, []):
        with pytest.raises(tk.TopicKeyError):
            tk.topic_state(broken)


# -- the trust section ----------------------------------------------------------------------

def test_null_is_no_trust_material() -> None:
    assert parse_n1p_trust(None) is None


def test_the_test_trust_parses() -> None:
    trust = parse_n1p_trust(BASE_TRUST)
    assert trust is not None
    assert trust.environment == "test" and trust.network == "testnet" and trust.quorum == 2
    assert trust.topic(TOPIC) is not None and trust.topic("0.0.1") is None
    assert [m.host for m in trust.mirrors] == ["mirror-a.n1p.test", "mirror-b.n1p.test"]
    assert trust.summary()["quorum"] == "2 of 2"


def _mutated(path: list[Any], value: Any) -> dict[str, Any]:
    data = copy.deepcopy(BASE_TRUST)
    target = data
    for key in path[:-1]:
        target = target[key]
    if value is KeyError:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return data


@pytest.mark.parametrize("path, value", [
    (["extra"], 1), (["environment"], KeyError), (["environment"], "Test"),
    (["network"], "previewnet"), (["tree"], "onetime.public-commitments/2"),
    (["anchor_formats"], []), (["anchor_formats"], ["onetime.hedera.anchor/1"]),
    (["anchor_formats"], ["onetime.hedera.anchor/2", "onetime.hedera.anchor/2"]),
    (["topics"], []), (["topics", 0, "topic_id"], "1.2.3"),
    (["topics", 0, "extra"], 1), (["topics", 0, "submit_keys"], []),
    (["mirrors"], []), (["mirrors", 0, "base_url"], "http://mirror-a.n1p.test"),
    (["mirrors", 0, "base_url"], "https://user:pw@mirror-a.n1p.test"),  # pragma: allowlist secret
    (["mirrors", 0, "base_url"], "https://mirror-a.n1p.test/?key=1"),
    (["mirrors", 0, "base_url"], "https://mirror-a.n1p.test/"),
    (["mirrors", 0, "base_url"], "https://mirror-a.n1p.test:99999"),
    (["mirrors", 0, "base_url"], "https://mirror-b.n1p.test"),
    (["mirrors", 0, "operator"], ""), (["mirrors", 0, "extra"], 1),
    (["quorum"], 0), (["quorum"], 3), (["quorum"], True), (["quorum"], "2"),
])
def test_a_malformed_trust_section_is_refused(path: list[Any], value: Any) -> None:
    with pytest.raises(N1PTrustError):
        parse_n1p_trust(_mutated(path, value))


def test_a_repeated_topic_is_refused() -> None:
    data = copy.deepcopy(BASE_TRUST)
    data["topics"].append(copy.deepcopy(data["topics"][0]))
    with pytest.raises(N1PTrustError, match="repeats"):
        parse_n1p_trust(data)


def test_several_topics_each_with_its_own_history() -> None:
    data = copy.deepcopy(BASE_TRUST)
    data["topics"].append({"topic_id": "0.0.7000002",
                           "submit_keys": [_period(KEY_B, "1.000000000")]})
    trust = parse_n1p_trust(data)
    assert trust is not None and len(trust.topics) == 2
    second = trust.topic("0.0.7000002")
    assert second is not None and second.submit_keys[0].key == KEY_B
