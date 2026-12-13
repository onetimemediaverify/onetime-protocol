"""Verify one file, and optionally a long-term proof package, against pinned trust.

Order of work::

    input        a JPEG, an MP4, or the OneTime app's share ZIP (media + README.md)
    credentials  the C2PA manifest store, located and parsed strictly (jumbf.py)
    C2PA         c2pa-rs validates the hard binding and every assertion hash (c2pa_layer.py)
    signer       the signing certificate is a pinned OneTime signer under a pinned root
    classical    ES256 over the claim, re-verified here from the embedded bytes
    validity     the certificate is valid now -- or, with a proof package, was valid when the
                 signature provably existed (historical validity)
    post-quantum the ML-DSA-65 countersignature, when OneTime's policy requires it
    identity     the signed identity-disclosure statement agrees with the identity assertion
    N1-P         optional: commitment, Merkle inclusion and the Hedera anchor (n1p/)

The verdict is ``VERIFIED`` only when every mandatory check passed. Anything the verifier
cannot establish is reported as such and never shown as a pass.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import (
    __version__,
    archive,
    assertions,
    c2pa_layer,
    certificates,
    cose,
    jumbf,
    limits,
    media,
    postquantum,
)
from .result import Check, Report, Status, Verdict
from .trust import TrustStore, load_trust

TITLES = {
    "input.format": "File type",
    "credentials.present": "Content Credentials present",
    "credentials.structure": "Content Credentials well formed",
    "media.integrity": "Media unchanged since signing",
    "signature.classical": "Classical signature (ES256)",
    "assertions.integrity": "Signed statements unchanged",
    "certificate.chain": "Signer is OneTime",
    "certificate.validity": "Signing certificate valid now",
    "signature.post_quantum": "Post-quantum signature (ML-DSA-65)",
    "identity.disclosure": "Identity disclosure consistent",
    "device.attestation": "Device attestation evidence",
    "timestamp.trusted": "Trusted timestamp",
    "historical.validity": "Signed while the certificate was valid",
}
FILE_CHECKS = ("input.format", "credentials.present", "credentials.structure", "media.integrity",
               "signature.classical", "assertions.integrity", "certificate.chain",
               "certificate.validity", "signature.post_quantum", "identity.disclosure",
               "device.attestation", "timestamp.trusted")
#: Checks that must PASS for VERIFIED. post_quantum and identity.disclosure may instead be
#: NOT_AVAILABLE (a file from before that protection existed); certificate.validity may be
#: replaced by historical.validity.
_ALWAYS_REQUIRED = ("input.format", "credentials.present", "credentials.structure",
                    "media.integrity", "signature.classical", "assertions.integrity",
                    "certificate.chain")
_PQ_ALTERATION = {postquantum.INVALID, postquantum.MISSING, postquantum.MALFORMED,
                  postquantum.COMMITMENT_MISMATCH}


class _Run:
    def __init__(self) -> None:
        self.checks: dict[str, Check] = {}
        self.warnings: list[str] = []

    def set(self, check_id: str, status: Status, code: str | None = None, summary: str = "",
            **details: Any) -> Check:
        item = Check(check_id, TITLES.get(check_id, check_id), status, code, summary,
                     {k: v for k, v in details.items() if v is not None})
        self.checks[check_id] = item
        return item

    def status(self, check_id: str) -> Status | None:
        item = self.checks.get(check_id)
        return item.status if item else None

    def skip_rest(self, reason: str) -> None:
        for check_id in FILE_CHECKS:
            if check_id not in self.checks:
                self.set(check_id, Status.NOT_CHECKED, "not_checked", reason)


def verify_file(path: str | Path, *, proof: str | Path | None = None,
                trust: TrustStore | None = None, online: bool = False,
                now: datetime | None = None, transport: Any = None) -> Report:
    """Verify ``path`` (and the proof package ``proof``, if given). Never raises for bad input."""
    trust = trust or load_trust()
    now = now or datetime.now(UTC)
    run = _Run()
    report = Report(verifier={"name": "onetime-verify", "version": __version__},
                    media={"input": Path(path).name}, trust=trust.summary(),
                    mode="online" if online else "offline")
    if not trust.is_builtin_production:
        report.warnings.append(
            f"Using {trust.profile.upper()} trust material from {trust.path}, not OneTime's "
            "built-in production trust. A result here says nothing about real OneTime files.")

    extracted = None
    try:
        source = Path(path)
        media_path = source
        try:
            size = source.stat().st_size
        except OSError as exc:
            run.set("input.format", Status.FAIL, "input.unreadable", f"Cannot read the file: {exc}")
            return _finish(report, run, Verdict.UNREADABLE)
        if size > limits.MAX_ARCHIVE_BYTES:
            run.set("input.format", Status.FAIL, "input.too_large", "The file is larger than any "
                    "file OneTime signs.", size=size)
            return _finish(report, run, Verdict.UNREADABLE)
        kind = media.sniff(source)
        if kind == media.ZIP:
            try:
                extracted = archive.extract_media(source)
            except archive.ArchiveError as exc:
                run.set("input.format", Status.FAIL, "archive.refused",
                        f"The ZIP is not a OneTime share archive this verifier will open: {exc}")
                return _finish(report, run, Verdict.UNREADABLE)
            media_path = extracted.path
            report.media.update(container="zip", entry=extracted.name,
                                readme_present=extracted.readme_present)
            kind = media.sniff(media_path)
        if kind not in media.SUPPORTED:
            run.set("input.format", Status.UNSUPPORTED, "input.unsupported",
                    "OneTime signs JPEG photos and MP4 videos. This file is neither.",
                    detected=kind)
            return _finish(report, run, Verdict.UNSUPPORTED_FORMAT)
        report.media.update(media_type=kind, size=media_path.stat().st_size,
                            sha256=media.sha256_file(media_path))
        run.set("input.format", Status.PASS, "input.supported", f"{kind}, identified from its bytes.")
        return _verify_media(report, run, media_path, kind, trust, now, proof, online, transport)
    except Exception as exc:  # noqa: BLE001 - the verifier never crashes on input
        run.set("input.format", run.status("input.format") or Status.NOT_CHECKED, "error", "")
        report.warnings.append(f"Internal error: {type(exc).__name__}: {exc}")
        return _finish(report, run, Verdict.ERROR)
    finally:
        if extracted is not None:
            extracted.cleanup()


def _verify_media(report: Report, run: _Run, media_path: Path, kind: str, trust: TrustStore,
                  now: datetime, proof: str | Path | None, online: bool,
                  transport: Any) -> Report:
    # -- the manifest store ------------------------------------------------------------
    try:
        store = jumbf.store_from_file(media_path, kind)
    except jumbf.NoManifestStore:
        run.set("credentials.present", Status.NOT_AVAILABLE, "credentials.absent",
                "The file carries no Content Credentials (no C2PA manifest).")
        return _finish(report, run, Verdict.NO_CREDENTIALS)
    except jumbf.JumbfError as exc:
        run.set("credentials.present", Status.PASS, "credentials.found", "")
        run.set("credentials.structure", Status.FAIL, "jumbf.malformed", str(exc))
        return _finish(report, run, Verdict.UNREADABLE)
    run.set("credentials.present", Status.PASS, "credentials.found",
            "A C2PA manifest store is embedded in the file.", store_bytes=len(store))

    read = c2pa_layer.read(media_path, kind, trust)
    report.verifier["c2pa_sdk"] = read.sdk_version
    if not read.available:
        run.set("credentials.structure", Status.NOT_CHECKED, "c2pa.unavailable", read.error or "")
        return _finish(report, run, Verdict.ERROR)
    if read.absent or read.error:
        run.set("credentials.structure", Status.FAIL, "c2pa.unreadable",
                "The C2PA validator could not read the manifest"
                + (f": {read.error}" if read.error else "."))
        return _finish(report, run, Verdict.UNREADABLE)
    try:
        active = jumbf.active_manifest(store, read.active_label)
        signature = cose.parse_claim_signature(active.signature)
    except (jumbf.JumbfError, cose.CoseError) as exc:
        run.set("credentials.structure", Status.FAIL, "manifest.malformed", str(exc))
        return _finish(report, run, Verdict.UNREADABLE)

    failures = read.failure_codes
    classified = (c2pa_layer.BINDING_FAILURES | c2pa_layer.SIGNATURE_FAILURES
                  | c2pa_layer.VALIDITY_CODES | c2pa_layer.CREDENTIAL_CODES)
    assertion_failures = sorted(c for c in failures - classified
                                if c.startswith(c2pa_layer.ASSERTION_FAILURES_PREFIX))
    timestamp_codes = sorted(c for c in failures | read.success if c.startswith("timeStamp."))
    unclassified = sorted(failures - classified - set(assertion_failures) - set(timestamp_codes))
    run.set("credentials.structure", Status.PASS, "manifest.parsed",
            "The manifest store, the active manifest and its COSE signature parse strictly.",
            active_manifest=active.label, claim=active.claim_label,
            c2pa_validation_state=read.state, ingredients=read.ingredient_count or None,
            unclassified_c2pa_failures=unclassified or None)
    if unclassified:
        report.warnings.append("The C2PA validator reported codes this verifier does not "
                               "classify: " + ", ".join(unclassified))

    # -- signer --------------------------------------------------------------------------
    chain = certificates.validate_chain(signature.certificate_chain, trust)
    c2pa_credential = sorted(failures & c2pa_layer.CREDENTIAL_CODES)
    expired_now = chain.leaf is not None and certificates.validity_at(chain.leaf, now) != "valid"
    if chain.trusted and expired_now and set(c2pa_credential) <= {"signingCredential.untrusted"}:
        # c2pa-rs judges trust at the current time, so an expired certificate also reads as
        # "untrusted" there. Expiry is a question of *when*, answered by certificate.validity
        # and historical.validity; the pinned chain itself is intact.
        run.set("certificate.chain", Status.PASS, chain.code, chain.summary,
                c2pa_codes_explained_by_expiry=c2pa_credential or None, **chain.details)
    elif chain.trusted and c2pa_credential:
        run.set("certificate.chain", Status.INDETERMINATE, "trust.validators_disagree",
                "The signer is a pinned OneTime certificate, but the C2PA validator reported a "
                "credential problem.", c2pa_codes=c2pa_credential, **chain.details)
    elif chain.trusted:
        run.set("certificate.chain", Status.PASS, chain.code, chain.summary, **chain.details)
    else:
        run.set("certificate.chain", Status.FAIL, chain.code, chain.summary,
                c2pa_codes=c2pa_credential or None, **chain.details)

    # -- classical signature (independent of time) -----------------------------------------
    sig_failures = sorted(failures & c2pa_layer.SIGNATURE_FAILURES)
    if signature.algorithm != cose.COSE_ALG_ES256:
        run.set("signature.classical", Status.UNSUPPORTED, "signature.algorithm_unsupported",
                f"COSE algorithm {signature.algorithm!r}; OneTime signs with ES256 (-7).")
    elif chain.leaf is None:
        run.set("signature.classical", Status.NOT_CHECKED, "signature.no_certificate",
                "There is no readable signing certificate to verify against.")
    else:
        message = cose.sig_structure(body_protected=signature.protected, claim=active.claim)
        ours = cose.verify_es256(chain.leaf.public_key(), signature.target_signature, message)
        if ours and not sig_failures:
            run.set("signature.classical", Status.PASS, "signature.valid",
                    "The ES256 signature over the claim verifies, here and in the C2PA validator.")
        else:
            run.set("signature.classical", Status.FAIL, "signature.invalid",
                    "The claim signature does not verify.", independent_check=ours,
                    c2pa_codes=sig_failures or None)

    # -- media and assertions (hashes checked by c2pa-rs) -------------------------------------
    binding_failures = sorted(failures & c2pa_layer.BINDING_FAILURES)
    if binding_failures:
        run.set("media.integrity", Status.FAIL, "media.hash_mismatch",
                "The media bytes are not the bytes OneTime signed.", c2pa_codes=binding_failures)
    elif c2pa_layer.BINDING_MATCH[kind] in read.success:
        run.set("media.integrity", Status.PASS, "media.hash_match",
                "Every signed byte of the media matches its signed hash.",
                c2pa_code=c2pa_layer.BINDING_MATCH[kind])
    else:
        run.set("media.integrity", Status.INDETERMINATE, "media.binding_not_reported",
                "The C2PA validator did not report the media hash as matching.")

    found = assertions.active_assertions(read.manifest_json)
    duplicates = found.pop("__duplicate__", None)
    if assertion_failures or duplicates:
        run.set("assertions.integrity", Status.FAIL, "assertions.mismatch",
                "A signed statement is missing, duplicated or not the one the claim references.",
                c2pa_codes=assertion_failures or None, duplicate_labels=duplicates)
    elif "assertion.hashedURI.match" in read.success:
        run.set("assertions.integrity", Status.PASS, "assertions.hash_match",
                "Every statement matches the hash the signed claim records for it.",
                assertions=sorted(found))
    else:
        run.set("assertions.integrity", Status.INDETERMINATE, "assertions.not_reported",
                "The C2PA validator did not report the statements' hashes as matching.")

    # -- certificate validity --------------------------------------------------------------
    leaf = chain.leaf
    if leaf is None:
        run.set("certificate.validity", Status.NOT_CHECKED, "certificate.absent", "")
    elif (validity := certificates.validity_at(leaf, now)) == "valid":
        run.set("certificate.validity", Status.PASS, "certificate.valid",
                "The signing certificate is within its validity period.",
                not_after=_iso(leaf.not_valid_after_utc))
    else:
        run.set("certificate.validity", Status.INDETERMINATE, f"certificate.{validity}",
                "The signing certificate is not valid now. A signature made while it was valid "
                "stays valid; that needs independent evidence of when the signature existed "
                "(see historical validity).",
                not_before=_iso(leaf.not_valid_before_utc),
                not_after=_iso(leaf.not_valid_after_utc),
                c2pa_codes=sorted(failures & c2pa_layer.VALIDITY_CODES) or None)

    # -- OneTime's statements ------------------------------------------------------------
    provenance = found.get(assertions.PROVENANCE)
    provenance = provenance if isinstance(provenance, dict) else None
    identity = found.get(assertions.IDENTITY)
    identity = identity if isinstance(identity, dict) else None

    if chain.trusted:
        pq = postquantum.evaluate(claim_signature=signature, claim=active.claim,
                                  manifest_label=active.label, provenance=provenance,
                                  bundle=trust.pq)
        status = {postquantum.VALID: Status.PASS, postquantum.NOT_REQUIRED: Status.NOT_AVAILABLE,
                  postquantum.UNSUPPORTED_ALGORITHM: Status.UNSUPPORTED,
                  postquantum.UNSUPPORTED_POLICY: Status.UNSUPPORTED,
                  postquantum.VERIFIER_UNAVAILABLE: Status.NOT_CHECKED}.get(pq.code, Status.FAIL)
        run.set("signature.post_quantum", status, pq.code, pq.summary, **pq.details())

        policy, claim_level, problem = assertions.disclosure(provenance, identity)
        if problem:
            run.set("identity.disclosure", Status.FAIL, f"identity.{problem}",
                    "The signed identity statements contradict each other.", policy=policy)
        elif policy is None:
            run.set("identity.disclosure", Status.NOT_AVAILABLE, "identity.no_policy",
                    "This file predates OneTime's signed identity-disclosure setting.")
        else:
            run.set("identity.disclosure", Status.PASS, "identity.consistent",
                    "The creator's signed choice to include or omit connected accounts matches "
                    "the identity statement.", policy=policy, claim_level=claim_level)
    else:
        for check_id in ("signature.post_quantum", "identity.disclosure"):
            run.set(check_id, Status.NOT_CHECKED, "not_checked",
                    "Only checked for files signed by OneTime.")

    code = ((provenance or {}).get("device") or {}).get("assurance_code") \
        if isinstance((provenance or {}).get("device"), dict) else None
    run.set("device.attestation", Status.NOT_AVAILABLE, "attestation.not_in_file",
            "The platform's attestation evidence (Android Key Attestation, Apple App Attest) is "
            "checked by OneTime at capture and is not in the file. The file carries OneTime's "
            "signed statement of the result, which cannot be re-checked independently.",
            signed_assurance_code=code if chain.trusted else None)

    if timestamp_codes:
        run.set("timestamp.trusted", Status.NOT_CHECKED, "timestamp.untrusted_authority",
                "The file carries a timestamp, but this verifier trusts no timestamp authority.",
                c2pa_codes=timestamp_codes)
    else:
        run.set("timestamp.trusted", Status.NOT_AVAILABLE, "timestamp.absent",
                "No trusted timestamp. OneTime files carry no timestamp-authority token; the "
                "capture time is OneTime's signed statement.")

    # -- long-term proof (N1-P) ------------------------------------------------------------
    evidence_time = None
    if proof is not None:
        evidence_time = _verify_proof(run, report, Path(proof), store, trust, now, online,
                                      transport)
    _historical(run, chain, evidence_time, proof is not None)

    signed_ok = all(run.status(c) == Status.PASS for c in ("certificate.chain",
                                                         "signature.classical",
                                                         "assertions.integrity"))
    if signed_ok:
        report.statements = assertions.statements(found)
    return _finish(report, run, _verdict(run))


def _verify_proof(run: _Run, report: Report, proof: Path, store: bytes, trust: TrustStore,
                  now: datetime, online: bool, transport: Any) -> datetime | None:
    try:
        data = proof.read_bytes()
    except OSError as exc:
        run.set("n1p.package", Status.FAIL, "package.unreadable", f"Cannot read: {exc}")
        return None
    if len(data) > limits.MAX_PROOF_PACKAGE_BYTES:
        run.set("n1p.package", Status.FAIL, "package.too_large",
                "The proof package is larger than any OneTime proof package.")
        return None
    from .n1p import verify_n1p  # imported here: the file path never needs it

    result = verify_n1p(data, store, trust.n1p_trust, now=now, online=online,
                        transport=transport)
    for item in result.checks:
        run.checks[item.id] = item
    report.warnings.extend(getattr(result, "warnings", []) or [])
    evidence = getattr(result, "evidence_time", None)
    return evidence if isinstance(evidence, datetime) else None


def _historical(run: _Run, chain: certificates.ChainResult, evidence_time: datetime | None,
                proof_given: bool) -> None:
    leaf = chain.leaf
    if leaf is None or not chain.trusted:
        run.set("historical.validity", Status.NOT_CHECKED, "not_checked",
                "Only checked for files signed by OneTime.")
        return
    if evidence_time is None:
        run.set("historical.validity", Status.NOT_AVAILABLE,
                "historical.no_evidence" if proof_given else "historical.no_proof",
                "No independent evidence of when the signature existed"
                + (" could be established from the proof package." if proof_given else
                   " (no proof package supplied)."))
        return
    state = certificates.validity_at(leaf, evidence_time)
    if state == "valid":
        run.set("historical.validity", Status.PASS, "historical.valid",
                "The signature provably existed while the signing certificate was valid.",
                evidence_time=_iso(evidence_time))
    else:
        run.set("historical.validity", Status.FAIL, f"historical.{state}",
                "The independent evidence time is outside the certificate's validity period.",
                evidence_time=_iso(evidence_time), not_before=_iso(leaf.not_valid_before_utc),
                not_after=_iso(leaf.not_valid_after_utc))


def _verdict(run: _Run) -> Verdict:
    s = run.status
    if s("certificate.chain") == Status.FAIL:
        return Verdict.OTHER_SIGNER
    pq = run.checks.get("signature.post_quantum")
    if (s("signature.classical") == Status.FAIL or s("media.integrity") == Status.FAIL
            or s("assertions.integrity") == Status.FAIL
            or (pq is not None and pq.status == Status.FAIL and pq.code in _PQ_ALTERATION)):
        return Verdict.ALTERED_OR_DAMAGED
    if any(s(c) != Status.PASS for c in _ALWAYS_REQUIRED):
        return Verdict.INDETERMINATE
    if s("signature.post_quantum") not in (Status.PASS, Status.NOT_AVAILABLE):
        return Verdict.INDETERMINATE
    if s("identity.disclosure") not in (Status.PASS, Status.NOT_AVAILABLE):
        return Verdict.INDETERMINATE
    if s("certificate.validity") != Status.PASS and s("historical.validity") != Status.PASS:
        return Verdict.INDETERMINATE
    if s("historical.validity") == Status.FAIL:
        # Independent evidence puts the signature outside the certificate's validity.
        return Verdict.INDETERMINATE
    if any(c.status == Status.FAIL for k, c in run.checks.items() if k.startswith("n1p.")):
        return Verdict.INDETERMINATE
    if s("credentials.structure") == Status.PASS and \
            run.checks["credentials.structure"].details.get("unclassified_c2pa_failures"):
        return Verdict.INDETERMINATE
    return Verdict.VERIFIED


def _finish(report: Report, run: _Run, verdict: Verdict) -> Report:
    run.skip_rest("Not checked: an earlier step decided the result.")
    from .n1p.verify import CHECK_IDS as N1P_CHECKS

    order = [*FILE_CHECKS, *N1P_CHECKS, "historical.validity"]
    report.checks = [run.checks[k] for k in order if k in run.checks]
    report.verdict = verdict
    report.warnings.extend(run.warnings)
    return report


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = ["FILE_CHECKS", "TITLES", "verify_file"]
