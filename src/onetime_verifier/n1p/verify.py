"""Verify an N1-P proof package against a file's manifest store: ``verify_n1p``.

Status: N1-P is implemented and was rehearsed on a staging test topic; it is NOT deployed in
production, and OneTime publishes no N1-P trust material (the production trust's ``n1p`` is
``null``).

The chain checked, each link a check of its own::

    n1p.package        the package parses strictly and addresses the trusted environment/topic
    n1p.commitment     C = commitment(environment, salt, SHA-256(manifest store))
    n1p.inclusion      root from C, leaf_index, tree_size, audit_path;
                       H = seal(environment, anchor.checkpoint_digest, tree_size, root)
                       must equal the anchor's public.head
    n1p.anchor         the anchor message read from the trusted topic through a quorum of
                       mirror nodes, running hash linked, at the package's position, a
                       well-formed /2 or /3 of the trusted environment with a sealed head
    n1p.topic_key      the topic's submit key in force at the anchor's consensus time T is
                       one the trust pins for T
    n1p.evidence_time  T, from Hedera consensus: the manifest store existed no later than T

A wrong salt, file, index, size or audit path, or another anchor, all fail the same way: the
recomputed sealed head differs (``n1p.inclusion``). Nothing in the package, the file or a
mirror answer can add a trusted topic or key.

Statuses. Offline, only the package, the commitment and the audit path's shape are checked;
the rest is NOT_CHECKED. With no N1-P trust material the anchor-dependent checks are
UNSUPPORTED. A mirror outage, too few answers, mirror disagreement or a broken running hash
is INDETERMINATE (retryable), never FAIL. A topic change the trust file does not account for
is INDETERMINATE until the trust material is updated, never FAIL.
"""

from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass, field
from typing import Any

from ..result import Check, Status
from . import anchor as anchors
from . import topic_keys
from .commitment import commitment, seal_digest, store_digest
from .hedera import (
    MirrorClient,
    MirrorDisagreement,
    MirrorMessage,
    MirrorUnavailable,
    QuorumReader,
    RunningHashBroken,
    Transport,
    UrllibTransport,
)
from .merkle import leaf_hash, root_from_inclusion
from .package import PackageError, PackageUnsupported, ProofPackage, parse_package
from .trust import N1PTrust

CHECK_IDS = ("n1p.package", "n1p.commitment", "n1p.inclusion", "n1p.anchor", "n1p.topic_key",
             "n1p.evidence_time")
TITLES = {
    "n1p.package": "Long-term proof package",
    "n1p.commitment": "Salted commitment to the manifest store",
    "n1p.inclusion": "Inclusion in OneTime's anchored commitment tree",
    "n1p.anchor": "Hedera anchor message",
    "n1p.topic_key": "Hedera topic submit key at the anchor's time",
    "n1p.evidence_time": "Existence time from Hedera consensus",
}
#: A checkpoint is anchored after it is signed; Hedera's clock and a verifier's may differ a
#: little, never by this much.
CLOCK_SKEW = _dt.timedelta(minutes=5)

NOT_DEPLOYED = ("OneTime has not published N1-P trust material because N1-P is not deployed "
                "in production, so this cannot be checked.")
CORROBORATION = ("Mirror agreement is third-party corroboration that the mirror operators serve "
                 "the same record, and the running hash shows the served chain is internally "
                 "consistent. Neither is a cryptographic proof from the Hedera network.")
EVIDENCE_TIME_MEANING = ("The manifest store existed no later than this instant, as fixed by "
                         "Hedera consensus. It is not the capture time or the signing time.")


@dataclass
class N1PResult:
    """Everything ``verify_n1p`` established. ``evidence_time`` is set only when every N1-P
    check passed online."""

    checks: list[Check]
    evidence_time: _dt.datetime | None = None
    consensus_timestamp: str | None = None
    environment: str | None = None
    network: str | None = None
    topic_id: str | None = None
    sequence_number: int | None = None
    key_established_by: str | None = None
    retryable: bool = False
    mode: str = "offline"
    details: dict[str, Any] = field(default_factory=dict)

    def check(self, check_id: str) -> Check | None:
        return next((c for c in self.checks if c.id == check_id), None)

    @property
    def established(self) -> bool:
        return self.evidence_time is not None and all(c.status is Status.PASS
                                                      for c in self.checks)

    @property
    def status(self) -> Status:
        """One status for the whole chain: PASS only when every check passed; otherwise the
        first of FAIL, INDETERMINATE, UNSUPPORTED, NOT_AVAILABLE, NOT_CHECKED present."""
        present = {c.status for c in self.checks}
        if present == {Status.PASS}:
            return Status.PASS
        for status in (Status.FAIL, Status.INDETERMINATE, Status.UNSUPPORTED,
                       Status.NOT_AVAILABLE, Status.NOT_CHECKED):
            if status in present:
                return status
        return Status.NOT_CHECKED   # pragma: no cover - every status is listed

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status.value, "established": self.established,
                "mode": self.mode, "retryable": self.retryable,
                "evidence_time": _iso(self.evidence_time),
                "evidence_time_meaning": EVIDENCE_TIME_MEANING if self.evidence_time else None,
                "consensus_timestamp": self.consensus_timestamp,
                "environment": self.environment, "network": self.network,
                "topic_id": self.topic_id, "sequence_number": self.sequence_number,
                "key_established_by": self.key_established_by,
                "checks": [c.to_dict() for c in self.checks], "details": dict(self.details)}


def _iso(value: _dt.datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(_dt.UTC).isoformat().replace("+00:00", "Z")


def consensus_instant(consensus_timestamp: str) -> _dt.datetime:
    """``seconds.nanoseconds`` -> an aware UTC instant, rounded DOWN to the microsecond (which
    can only make the existence time earlier, never later)."""
    seconds, nanos = divmod(topic_keys.consensus_ns(consensus_timestamp), 1_000_000_000)
    return (_dt.datetime.fromtimestamp(seconds, _dt.UTC)
            + _dt.timedelta(microseconds=nanos // 1000))


class _Checks:
    def __init__(self) -> None:
        self.done: dict[str, Check] = {}

    def set(self, check_id: str, status: Status, summary: str, *, code: str | None = None,
            details: dict[str, Any] | None = None) -> None:
        self.done[check_id] = Check(check_id, TITLES[check_id], status, code=code,
                                    summary=summary, details=dict(details or {}))

    def rest(self, status: Status, summary: str, *, code: str | None = None) -> None:
        for check_id in CHECK_IDS:
            if check_id not in self.done:
                self.set(check_id, status, summary, code=code)

    def ordered(self) -> list[Check]:
        return [self.done[i] for i in CHECK_IDS]


def verify_n1p(package_bytes: bytes, store: bytes, trust: N1PTrust | None, *,
               now: _dt.datetime, online: bool, transport: Transport | None = None,
               claimed_signing_time: _dt.datetime | None = None) -> N1PResult:
    """Verify one ``onetime.proof-package/2`` against ``store``, the complete C2PA manifest
    store bytes extracted from the media file (the JUMBF ``c2pa`` superbox).

    ``trust``: the ``n1p`` section of the chosen trust file (None: no N1-P trust material).
    ``online``: read the anchor and the topic record from the trust file's mirror nodes
    through ``transport`` (default: HTTPS with the standard library). Offline opens no
    socket. ``now`` (timezone-aware) is the verifier's clock; ``claimed_signing_time``, when
    the caller has one, must not be after the anchor (plus 5 minutes of clock skew).
    """
    if now.tzinfo is None or (claimed_signing_time is not None
                              and claimed_signing_time.tzinfo is None):
        raise ValueError("times must be timezone-aware")
    out = _Checks()
    result = N1PResult(checks=[], mode="online" if online else "offline")

    # -- n1p.package ---------------------------------------------------------------------
    try:
        package = parse_package(package_bytes)
    except PackageUnsupported as unsupported:
        out.set("n1p.package", Status.UNSUPPORTED, str(unsupported), code=unsupported.code)
        out.rest(Status.NOT_CHECKED, "Not checked: the package is not one this verifier "
                 "supports.", code="n1p.package_unsupported")
        result.checks = out.ordered()
        return result
    except PackageError as malformed:
        out.set("n1p.package", Status.FAIL, f"The proof package is malformed: {malformed}.",
                code=malformed.code)
        out.rest(Status.NOT_CHECKED, "Not checked: the proof package is malformed.",
                 code="n1p.package_malformed")
        result.checks = out.ordered()
        return result
    result.environment = package.environment
    result.network = package.anchor.network
    result.topic_id = package.anchor.topic_id
    result.sequence_number = package.anchor.sequence_number
    package_details = {"format": "onetime.proof-package/2", "environment": package.environment,
                       "network": package.anchor.network, "topic_id": package.anchor.topic_id,
                       "sequence_number": package.anchor.sequence_number,
                       "consensus_timestamp": package.anchor.consensus_timestamp,
                       "leaf_index": package.leaf_index, "tree_size": package.tree_size,
                       "audit_path_length": len(package.audit_path)}
    if trust is not None:
        problem = _addresses_trust(package, trust)
        if problem is not None:
            code, summary = problem
            out.set("n1p.package", Status.FAIL, summary, code=code, details=package_details)
            out.rest(Status.NOT_CHECKED, "Not checked: the package does not address the "
                     "trusted N1-P environment and topic.", code="n1p.package_not_trusted")
            result.checks = out.ordered()
            return result
        out.set("n1p.package", Status.PASS, "The proof package is well-formed and names the "
                "trusted environment, network and topic.", details=package_details)
    else:
        out.set("n1p.package", Status.PASS, "The proof package is well-formed. No N1-P trust "
                "material is available to say whether its environment and topic are "
                "OneTime's.", details=package_details)

    # -- n1p.commitment ------------------------------------------------------------------
    if not isinstance(store, (bytes, bytearray)) or not store:
        out.set("n1p.commitment", Status.NOT_AVAILABLE, "The file holds no manifest store, so "
                "there is nothing to commit to.", code="n1p.commitment.no_manifest_store")
        out.rest(Status.NOT_CHECKED, "Not checked: no manifest store.",
                 code="n1p.no_manifest_store")
        result.checks = out.ordered()
        return result
    leaf = commitment(environment=package.environment, salt=package.salt, store=bytes(store))
    # Computing the commitment proves nothing by itself: it is PASS only once n1p.inclusion
    # shows that OneTime's anchored tree contains it.
    commitment_details = {"store_sha256": store_digest(bytes(store)).hex(),
                          "commitment": leaf.hex()}
    out.set("n1p.commitment", Status.NOT_CHECKED, "Computed the salted commitment from this "
            "file's complete manifest store and the package's salt. It is confirmed only by "
            "the inclusion check.", code="n1p.commitment.unconfirmed",
            details=commitment_details)

    # -- n1p.inclusion (shape) -------------------------------------------------------------
    root = root_from_inclusion(leaf_hash(leaf), package.leaf_index, package.tree_size,
                               package.audit_path)
    if root is None:
        out.set("n1p.inclusion", Status.FAIL, "The audit path cannot belong to a tree of the "
                "package's size at the package's leaf index.", code="n1p.inclusion.path_shape")
        out.rest(Status.NOT_CHECKED, "Not checked: the package's audit path is malformed.",
                 code="n1p.inclusion_failed")
        result.checks = out.ordered()
        return result

    if trust is None:
        out.rest(Status.UNSUPPORTED, NOT_DEPLOYED, code="n1p.not_deployed")
        result.checks = out.ordered()
        return result
    if not online:
        out.set("n1p.inclusion", Status.NOT_CHECKED, "Offline: the audit path has the right "
                "shape for the package's leaf index and tree size, but whether the root it "
                "gives is the one OneTime anchored is decided only against the anchor's "
                "sealed head, which is read online.", code="n1p.inclusion.offline")
        out.rest(Status.NOT_CHECKED, "Offline: the Hedera anchor, the topic's submit key and "
                 "the existence time are read from Hedera mirror nodes only in online mode.",
                 code="n1p.offline")
        result.checks = out.ordered()
        return result

    # -- online ----------------------------------------------------------------------------
    reader = QuorumReader([MirrorClient(m.base_url, transport or UrllibTransport())
                           for m in trust.mirrors], required=trust.quorum)
    result.details["mirrors"] = reader.description
    topic = trust.topic(package.anchor.topic_id)
    if topic is None:   # pragma: no cover - _addresses_trust refused it above
        raise RuntimeError("the package's topic is not in the trust file")
    anchor = _anchor(out, result, reader, package, trust)
    if anchor is None:
        out.rest(Status.NOT_CHECKED, "Not checked: the anchor message was not established.",
                 code="n1p.anchor_not_established")
        result.checks = out.ordered()
        return result

    # -- n1p.inclusion (against the anchored sealed head) ----------------------------------
    sealed = seal_digest(environment=package.environment,
                         checkpoint_digest=anchor.checkpoint_digest, size=package.tree_size,
                         root=root).hex()
    if sealed != anchor.public_head:
        out.set("n1p.inclusion", Status.FAIL, "The sealed head recomputed from this file's "
                "manifest store and the package does not equal the anchor's. The package does "
                "not prove this manifest store in this anchor (another file, or a changed "
                "salt, leaf index, tree size or audit path).",
                code="n1p.inclusion.sealed_head_mismatch",
                details={"anchored_head": anchor.public_head, "recomputed_head": sealed})
        out.rest(Status.NOT_CHECKED, "Not checked: inclusion failed.",
                 code="n1p.inclusion_failed")
        result.checks = out.ordered()
        return result
    out.set("n1p.inclusion", Status.PASS, "The commitment, the package's audit path and tree "
            "size, the environment and the anchor's checkpoint digest give exactly the sealed "
            "head the anchor carries.", details={"sealed_head": sealed})
    out.set("n1p.commitment", Status.PASS, "This file's manifest store, with the package's "
            "salt, gives a commitment that OneTime's anchored tree contains.",
            details=commitment_details)

    # -- n1p.topic_key -------------------------------------------------------------------
    keyed = _topic_key(out, result, reader, package, topic.submit_keys)
    if not keyed:
        out.rest(Status.NOT_CHECKED, "Not checked: the topic's submit key at the anchor's "
                 "time was not established.", code="n1p.topic_key_not_established")
        result.checks = out.ordered()
        return result

    # -- n1p.evidence_time -----------------------------------------------------------------
    stamp = package.anchor.consensus_timestamp
    existed_by = consensus_instant(stamp)
    when = {"consensus_timestamp": stamp, "evidence_time": _iso(existed_by),
            "meaning": EVIDENCE_TIME_MEANING}
    if existed_by > now.astimezone(_dt.UTC) + CLOCK_SKEW:
        out.set("n1p.evidence_time", Status.FAIL, "The anchor's consensus time is in the "
                "future of this verifier's clock.", code="n1p.evidence_time.anchor_in_future",
                details={**when, "now": _iso(now)})
    elif claimed_signing_time is not None and claimed_signing_time.astimezone(
            _dt.UTC) > existed_by + CLOCK_SKEW:
        out.set("n1p.evidence_time", Status.FAIL, "The manifest claims a signing time after "
                "the anchor that proves it existed.", code="n1p.evidence_time.claim_after_anchor",
                details={**when, "claimed_signing_time": _iso(claimed_signing_time)})
    else:
        out.set("n1p.evidence_time", Status.PASS, f"The manifest store existed no later than "
                f"{_iso(existed_by)} (Hedera consensus time of the anchor). This is not the "
                "capture time or the signing time.", details=when)
        result.evidence_time = existed_by
        result.consensus_timestamp = stamp
    result.checks = out.ordered()
    return result


def _addresses_trust(package: ProofPackage, trust: N1PTrust) -> tuple[str, str] | None:
    if package.environment != trust.environment:
        return ("n1p.package.environment_mismatch",
                f"The package is for the environment '{package.environment}', not the trusted "
                f"'{trust.environment}'.")
    if package.anchor.network != trust.network \
            or trust.topic(package.anchor.topic_id) is None:
        return ("n1p.package.topic_not_trusted",
                f"The package names the topic {package.anchor.topic_id} on "
                f"{package.anchor.network}, which the trust file does not list.")
    return None


def _anchor(out: _Checks, result: N1PResult, reader: QuorumReader, package: ProofPackage,
            trust: N1PTrust) -> anchors.Anchor | None:
    position = package.anchor
    where = {"topic_id": position.topic_id, "sequence_number": position.sequence_number,
             "network": position.network, "mirrors": reader.description,
             "corroboration": CORROBORATION}
    try:
        message: MirrorMessage | None = reader.linked_message(position.topic_id,
                                                              position.sequence_number)
    except RunningHashBroken as broken:
        _undetermined(out, result, "The anchor message's running hash does not follow "
                      f"from the previous message's ({broken}). Retry later or with "
                      "other mirror nodes.", "n1p.anchor.running_hash_broken", where)
        return None
    except MirrorDisagreement as disagree:
        _undetermined(out, result, f"Mirror nodes disagree ({disagree}). Someone is "
                      "wrong and the verifier cannot tell who; this says nothing about "
                      "the file.", "n1p.anchor.mirrors_disagree", where)
        return None
    except MirrorUnavailable as down:
        _undetermined(out, result, f"The anchor could not be read from enough mirror "
                      f"nodes ({down}). Retry later.", "n1p.anchor.mirror_unavailable", where)
        return None
    if message is None:
        out.set("n1p.anchor", Status.FAIL, "The mirror nodes hold no message at the position "
                "the package names.", code="n1p.anchor.missing", details=where)
        return None
    where = {**where, "consensus_timestamp": message.consensus_timestamp,
             "payer_account_id": message.payer_account_id, "running_hash_linked": True}
    if message.consensus_timestamp != position.consensus_timestamp:
        out.set("n1p.anchor", Status.FAIL, "The message at the package's position has another "
                "consensus timestamp than the package states.",
                code="n1p.anchor.position_mismatch",
                details={**where, "package_consensus_timestamp": position.consensus_timestamp})
        return None
    try:
        anchor = anchors.decode_anchor(message.message)
    except anchors.AnchorUnsupported as later:
        out.set("n1p.anchor", Status.UNSUPPORTED, f"{later}.",
                code="n1p.anchor.unsupported_format", details=where)
        return None
    except anchors.AnchorError as bad:
        out.set("n1p.anchor", Status.FAIL, f"The message is not a OneTime anchor: {bad}.",
                code="n1p.anchor.not_an_anchor", details=where)
        return None
    where = {**where, "format": anchor.format, "environment": anchor.environment,
             "checkpoint_digest": anchor.checkpoint_digest, "issued_at": anchor.issued_at}
    if not anchor.has_public:
        out.set("n1p.anchor", Status.FAIL, "The anchor carries no sealed public head, so it "
                "cannot prove a package.", code="n1p.anchor.no_public_head", details=where)
        return None
    if anchor.format not in trust.anchor_formats:
        out.set("n1p.anchor", Status.UNSUPPORTED, f"The trust file does not accept "
                f"{anchor.format} anchors.", code="n1p.anchor.format_not_accepted",
                details=where)
        return None
    if anchor.environment != package.environment:
        out.set("n1p.anchor", Status.FAIL, "The anchor is for another environment than the "
                "package.", code="n1p.anchor.environment_mismatch", details=where)
        return None
    out.set("n1p.anchor", Status.PASS, f"Read the anchor ({anchor.format}) at sequence "
            f"{position.sequence_number} of topic {position.topic_id} from "
            f"{reader.description}; every answer agreed and its running hash follows from the "
            f"previous message's. {CORROBORATION}", details=where)
    return anchor


def _undetermined(out: _Checks, result: N1PResult, summary: str, code: str,
                  details: dict[str, Any]) -> None:
    out.set("n1p.anchor", Status.INDETERMINATE, summary, code=code,
            details={**details, "retryable": True})
    result.retryable = True
    return None


def _topic_key(out: _Checks, result: N1PResult, reader: QuorumReader, package: ProofPackage,
               periods: tuple[topic_keys.KeyPeriod, ...]) -> bool:
    topic_id, stamp = package.anchor.topic_id, package.anchor.consensus_timestamp
    base = {"topic_id": topic_id, "consensus_timestamp": stamp, "mirrors": reader.description}
    try:
        state = reader.topic_state(topic_id)
    except MirrorDisagreement as disagree:
        out.set("n1p.topic_key", Status.INDETERMINATE, f"Mirror nodes disagree about the "
                f"topic's record ({disagree}). Retry later.",
                code="n1p.topic_key.mirrors_disagree", details={**base, "retryable": True})
        result.retryable = True
        return False
    except MirrorUnavailable as down:
        out.set("n1p.topic_key", Status.INDETERMINATE, f"The topic's record could not be read "
                f"from enough mirror nodes ({down}). Retry later.",
                code="n1p.topic_key.mirror_unavailable", details={**base, "retryable": True})
        result.retryable = True
        return False
    if state is None:
        out.set("n1p.topic_key", Status.INDETERMINATE, "The mirror nodes do not know the "
                "topic's record. Retry later.", code="n1p.topic_key.record_missing",
                details={**base, "retryable": True})
        result.retryable = True
        return False
    details = {**base, "topic_state_from": state.state_from, "topic_deleted": state.deleted,
               "current_submit_key": None if state.submit_key is None else
               {"key_type": state.submit_key[0], "key": state.submit_key[1]}}
    keyed = topic_keys.check(periods, state, topic_id=topic_id, consensus_timestamp=stamp)
    if keyed.status == topic_keys.INVALID:
        summaries = {
            "not_pinned": "Hedera's record shows the message was authorized by a submit key "
                          "the trust file does not pin for that time.",
            "no_submit_key": "The topic has no submit key: anyone could write to it, so its "
                             "messages prove nothing about OneTime.",
            "wrong_topic_record": "The mirror nodes returned another topic's record.",
        }
        out.set("n1p.topic_key", Status.FAIL, summaries[str(keyed.reason)],
                code=f"n1p.topic_key.{keyed.reason}", details=details)
        return False
    if keyed.status == topic_keys.UNCONFIRMED:
        summaries = {
            "changed_after_trust": "The topic changed after the anchor in a way the trust "
                                   "file does not account for, so the key in force at the "
                                   "anchor's time cannot be established. Update the trust "
                                   "material; this is not a failure.",
            "unknown_at_anchor": "The topic changed after the anchor and the trust file's "
                                 "submit-key history does not reach back to the anchor's "
                                 "time. Update the trust material; this is not a failure.",
        }
        out.set("n1p.topic_key", Status.INDETERMINATE, summaries[str(keyed.reason)],
                code=f"n1p.topic_key.{keyed.reason}", details={**details, "retryable": False})
        return False
    result.key_established_by = keyed.established_by
    if keyed.established_by == "hedera":
        summary = ("The topic's current record, unchanged since before the anchor, shows the "
                   "submit key that authorized the message; the trust file pins that key for "
                   "the anchor's time.")
    else:
        summary = ("The topic changed after the anchor; the trust file's pinned history, whose "
                   "newest period is exactly the topic's current record, gives the submit key "
                   "in force at the anchor's time. This rests on the trust file, not on "
                   "Hedera's record.")
    out.set("n1p.topic_key", Status.PASS, summary,
            details={**details, "established_by": keyed.established_by,
                     "period": keyed.period})
    return True


__all__ = ["CHECK_IDS", "CLOCK_SKEW", "N1PResult", "consensus_instant", "verify_n1p"]
