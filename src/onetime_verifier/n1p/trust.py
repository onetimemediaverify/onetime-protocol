"""The ``n1p`` section of the verifier trust file (``onetime.verifier-trust/1``).

Everything that decides trust in an N1-P proof comes from this section of the trust file the
user chose -- never from the package, the file or a mirror. A package can name a topic, but
the verifier accepts it only when the topic is listed here, with its submit-key history.

**Production (v0.1): ``"n1p": null``.** N1-P is implemented and was rehearsed on a staging
test topic, but it is NOT deployed in production, so OneTime publishes no N1-P trust material
and the built-in production trust carries none. With ``null`` every anchor-dependent N1-P
check is UNSUPPORTED. Non-null values belong only in test or staging trust files.

Format (every field required unless marked optional; no other field is accepted)::

    "n1p": {
      "environment": "staging",
          # the N1-P environment name the commitments and seals use (domain separation);
          # a package naming another environment fails
      "network": "testnet",
          # "mainnet" | "testnet": the Hedera network of the topics below
      "tree": "onetime.public-commitments/1",
          # the public commitment tree the anchors seal
      "anchor_formats": ["onetime.hedera.anchor/2", "onetime.hedera.anchor/3"],
          # the anchor formats accepted as carrying the sealed head (a non-empty subset of
          # these two; /1 never carries it)
      "topics": [
        {"topic_id": "0.0.1234",
         "submit_keys": [
           {"key_type": "ED25519",           # ED25519 | ECDSA_SECP256K1 | ProtobufEncoded
            "key": "<lowercase hex>",        # the public key as the mirror reports it
            "from": "<seconds>.<9 digits>",  # Hedera consensus time the key came into force
            "until": "<seconds>.<9 digits>" | null,   # exclusive; null = still in force
            "note": "..."}],                  # optional
         "note": "..."}],                     # optional
          # 1 to 16 topics, each with 1 to 64 consecutive periods (oldest first, each
          # beginning exactly where the previous ends, only the newest open). Rotating a key
          # adds a period; retiring a topic and starting a new one adds a topic.
      "mirrors": [{"base_url": "https://<mirror host>[/<path>]", "operator": "..."}],
          # 1 to 8 Hedera mirror nodes, distinct hosts, HTTPS only, no query, no credentials
      "quorum": 2,
          # how many mirrors must answer; every answer must be identical (1 .. len(mirrors))
      "note": "..."                            # optional
    }

Mirror agreement is third-party corroboration: several operators serve the same record. It
is not a cryptographic proof from the Hedera network (mirror nodes are not consensus nodes,
and operators may share an upstream). The verifier also recomputes the topic's running hash
(version 3) from the previous message, so a mirror cannot change a message without breaking
the chain it serves -- still mirror data, not a network signature.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .anchor import PUBLIC_FORMATS
from .commitment import PUBLIC_TREE_ID, is_environment
from .package import NETWORKS
from .topic_keys import KeyPeriod, TopicKeyError, parse_periods

_FIELDS = {"environment", "network", "tree", "anchor_formats", "topics", "mirrors", "quorum"}
_OPTIONAL = {"note"}
_TOPIC_FIELDS = {"topic_id", "submit_keys"}
_MIRROR_FIELDS = {"base_url", "operator"}
_TOPIC = re.compile(r"0\.0\.\d{1,12}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
MAX_TOPICS = 16
MAX_MIRRORS = 8


class N1PTrustError(ValueError):
    """The ``n1p`` trust section is malformed (a trust file is never read partly)."""


@dataclass(frozen=True)
class N1PTopic:
    topic_id: str
    submit_keys: tuple[KeyPeriod, ...]


@dataclass(frozen=True)
class MirrorNode:
    base_url: str
    operator: str

    @property
    def host(self) -> str:
        return urlsplit(self.base_url).hostname or ""


@dataclass(frozen=True)
class N1PTrust:
    environment: str
    network: str
    tree: str
    anchor_formats: frozenset[str]
    topics: tuple[N1PTopic, ...]
    mirrors: tuple[MirrorNode, ...]
    quorum: int

    def topic(self, topic_id: str) -> N1PTopic | None:
        return next((t for t in self.topics if t.topic_id == topic_id), None)

    def summary(self) -> dict[str, Any]:
        return {"environment": self.environment, "network": self.network,
                "topics": [t.topic_id for t in self.topics],
                "anchor_formats": sorted(self.anchor_formats),
                "mirrors": [m.host for m in self.mirrors],
                "quorum": f"{self.quorum} of {len(self.mirrors)}"}


def _text(value: Any, what: str, *, limit: int = 512) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise N1PTrustError(f"n1p.{what} must be non-empty text")
    return value


def _mirror(raw: Any, i: int) -> MirrorNode:
    what = f"mirrors[{i}]"
    if not isinstance(raw, dict) or set(raw) != _MIRROR_FIELDS:
        raise N1PTrustError(f"n1p.{what} must have exactly base_url and operator")
    url = _text(raw["base_url"], f"{what}.base_url", limit=256)
    operator = _text(raw["operator"], f"{what}.operator", limit=128)
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username is not None or parts.password is not None \
            or parts.query or parts.fragment or not parts.hostname \
            or _HOST.fullmatch(parts.hostname) is None or url != url.strip() \
            or url.endswith("/") or "\\" in url:
        raise N1PTrustError(f"n1p.{what}.base_url must be https://host[:port][/path], without "
                            "credentials, query, fragment or trailing slash")
    try:
        _ = parts.port
    except ValueError:
        raise N1PTrustError(f"n1p.{what}.base_url has an invalid port") from None
    return MirrorNode(url, operator)


def parse_n1p_trust(raw: Any) -> N1PTrust | None:
    """The ``n1p`` section, strictly; None when it is ``null`` (production in v0.1)."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or not _FIELDS <= set(raw) or set(raw) - _FIELDS - _OPTIONAL:
        raise N1PTrustError(f"n1p must have exactly {sorted(_FIELDS)} (and optionally note)")
    if "note" in raw:
        _text(raw["note"], "note", limit=2048)
    environment = raw["environment"]
    if not is_environment(environment):
        raise N1PTrustError("n1p.environment is not an environment name")
    if raw["network"] not in NETWORKS:
        raise N1PTrustError("n1p.network must be mainnet or testnet")
    if raw["tree"] != PUBLIC_TREE_ID:
        raise N1PTrustError(f"n1p.tree must be {PUBLIC_TREE_ID}")
    formats = raw["anchor_formats"]
    if not isinstance(formats, list) or not formats or len(set(formats)) != len(formats) \
            or not set(formats) <= set(PUBLIC_FORMATS):
        raise N1PTrustError("n1p.anchor_formats must list onetime.hedera.anchor/2 and/or /3")
    topics_raw = raw["topics"]
    if not isinstance(topics_raw, list) or not 1 <= len(topics_raw) <= MAX_TOPICS:
        raise N1PTrustError("n1p.topics must list 1 to 16 topics")
    topics: list[N1PTopic] = []
    for i, entry in enumerate(topics_raw):
        if not isinstance(entry, dict) or not _TOPIC_FIELDS <= set(entry) \
                or set(entry) - _TOPIC_FIELDS - _OPTIONAL:
            raise N1PTrustError(f"n1p.topics[{i}] must have topic_id and submit_keys")
        if "note" in entry:
            _text(entry["note"], f"topics[{i}].note", limit=2048)
        topic_id = entry["topic_id"]
        if not isinstance(topic_id, str) or _TOPIC.fullmatch(topic_id) is None:
            raise N1PTrustError(f"n1p.topics[{i}].topic_id is not 0.0.<number>")
        if any(t.topic_id == topic_id for t in topics):
            raise N1PTrustError(f"n1p.topics[{i}] repeats {topic_id}")
        try:
            periods = parse_periods(entry["submit_keys"])
        except TopicKeyError as wrong:
            raise N1PTrustError(f"n1p.topics[{i}].{wrong}") from None
        topics.append(N1PTopic(topic_id, periods))
    mirrors_raw = raw["mirrors"]
    if not isinstance(mirrors_raw, list) or not 1 <= len(mirrors_raw) <= MAX_MIRRORS:
        raise N1PTrustError("n1p.mirrors must list 1 to 8 mirror nodes")
    mirrors = tuple(_mirror(m, i) for i, m in enumerate(mirrors_raw))
    if len({m.host for m in mirrors}) != len(mirrors):
        raise N1PTrustError("n1p.mirrors must name distinct hosts")
    quorum = raw["quorum"]
    if not isinstance(quorum, int) or isinstance(quorum, bool) \
            or not 1 <= quorum <= len(mirrors):
        raise N1PTrustError("n1p.quorum must be between 1 and the number of mirrors")
    return N1PTrust(environment=environment, network=raw["network"], tree=raw["tree"],
                    anchor_formats=frozenset(formats), topics=tuple(topics), mirrors=mirrors,
                    quorum=quorum)


__all__ = ["MirrorNode", "N1PTopic", "N1PTrust", "N1PTrustError", "parse_n1p_trust"]
