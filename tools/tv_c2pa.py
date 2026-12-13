"""c2pa-rs (through c2pa-python 0.37.12) for the test-vector generator: embed, sign, read.

TEST-VECTOR TOOLING ONLY, never part of the verifier.

Why the embeddable functions
----------------------------
The generator uses c2pa-rs's *embeddable manifest* functions: a fixed-size placeholder is put
into the media, the hard binding is computed over the media with the placeholder in place, and
the signed manifest then overwrites the placeholder byte for byte. That gives the vectors the
hard-binding shape OneTime files have: ``c2pa.hash.data`` with exactly one exclusion (the APP11
slot) for JPEG, and ``c2pa.hash.bmff.v3`` with fixed-size (4 MiB) Merkle leaves for MP4.
``Builder.sign`` would let c2pa-rs choose a different binding (a flat BMFF hash, its own
exclusions).

c2pa-python 0.37.12 loads c2pa-rs 0.91 but does not bind ``c2pa_builder_placeholder``,
``c2pa_builder_sign_embeddable``, ``c2pa_builder_update_hash_from_stream``,
``c2pa_builder_set_fixed_size_merkle`` or ``c2pa_builder_hash_mdat_bytes``; they are bound here
with ctypes against the library c2pa-python already loaded. If an upgrade moves them, this
module fails at import, loudly.
"""

from __future__ import annotations

import ctypes
import io
import json
import struct
from collections.abc import Callable
from typing import Any

import c2pa
import cbor2
from c2pa import c2pa as _wrapper
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

C2PA_UUID = bytes.fromhex("d8fec3d61b0e483c92975828877ec481")
#: Extra claim-signature room: RFC 7468 explanatory text before the certificate PEM. c2pa-rs
#: sizes a callback signer's signature slot as 10000 + len(certs), and ``pem::parse_many`` skips
#: explanatory text, so the x5chain is unchanged while the ``pad`` grows -- room for the
#: ML-DSA-65 countersignature, giving a claim signature of the size OneTime files carry.
SIGNATURE_RESERVE_BYTES = 8192
MERKLE_CHUNK_BYTES = 4 * 1024 * 1024
_RESERVE_HEADER = (b"Test-vector claim-signature reserve. RFC 7468 explanatory text: not a "
                   b"certificate.\n")

_lib = ctypes.CDLL(_wrapper._lib._name)
_u8p = ctypes.POINTER(ctypes.c_ubyte)
for _name in ("c2pa_builder_placeholder", "c2pa_builder_sign_embeddable"):
    _fn = getattr(_lib, _name)
    _fn.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(_u8p)]
    _fn.restype = ctypes.c_int64
_lib.c2pa_builder_hash_type.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
                                        ctypes.POINTER(ctypes.c_int)]
_lib.c2pa_builder_hash_type.restype = ctypes.c_int
_lib.c2pa_builder_update_hash_from_stream.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
                                                      ctypes.c_void_p]
_lib.c2pa_builder_update_hash_from_stream.restype = ctypes.c_int
_lib.c2pa_builder_set_fixed_size_merkle.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
_lib.c2pa_builder_set_fixed_size_merkle.restype = ctypes.c_int
_lib.c2pa_builder_hash_mdat_bytes.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                              ctypes.c_char_p, ctypes.c_size_t, ctypes.c_bool]
_lib.c2pa_builder_hash_mdat_bytes.restype = ctypes.c_int
_lib.c2pa_error.argtypes = []
_lib.c2pa_error.restype = ctypes.c_void_p
_lib.c2pa_free.argtypes = [ctypes.c_void_p]
_lib.c2pa_free.restype = ctypes.c_int
_lib.c2pa_string_free.argtypes = [ctypes.c_void_p]
_lib.c2pa_string_free.restype = None


def _handle(builder: c2pa.Builder) -> ctypes.c_void_p:
    handle = getattr(builder, "_handle", None)
    if handle is None:
        raise RuntimeError("c2pa-python no longer exposes the Builder handle")
    return ctypes.c_void_p(handle) if isinstance(handle, int) else ctypes.cast(
        handle, ctypes.c_void_p)


def _error() -> str:
    ptr = _lib.c2pa_error()
    if not ptr:
        return "unknown c2pa-rs error"
    try:
        return ctypes.string_at(ptr).decode("utf-8", "replace")
    finally:
        _lib.c2pa_string_free(ptr)


def _check(result: int) -> None:
    if result != 0:
        raise RuntimeError(_error())


def _bytes(fn: Any, builder: c2pa.Builder, media_type: str) -> bytes:
    out = _u8p()
    size = fn(_handle(builder), media_type.encode("ascii"), ctypes.byref(out))
    if size < 0:
        raise RuntimeError(_error())
    try:
        return ctypes.string_at(out, size)
    finally:
        if out:
            _lib.c2pa_free(ctypes.cast(out, ctypes.c_void_p))


def hash_type(builder: c2pa.Builder, media_type: str) -> str:
    out = ctypes.c_int(-1)
    _check(_lib.c2pa_builder_hash_type(_handle(builder), media_type.encode("ascii"),
                                       ctypes.byref(out)))
    return {0: "DataHash", 1: "BmffHash", 2: "BoxHash"}.get(out.value, f"unknown({out.value})")


# --------------------------------------------------------------------------------------
# Signers
# --------------------------------------------------------------------------------------

def reserve_text(extra_bytes: int) -> bytes:
    if extra_bytes <= 0:
        return b""
    body = bytearray(_RESERVE_HEADER)
    while len(body) < extra_bytes:
        line = min(64, extra_bytes - len(body) - 1)
        body += b"." * line + b"\n"
    return bytes(body[:extra_bytes])


def es256_callback(key: ec.EllipticCurvePrivateKey) -> Callable[[bytes], bytes]:
    """Raw r||s ES256 over the bytes c2pa-rs hands over (deterministic, RFC 6979)."""

    def sign(data: bytes) -> bytes:
        der = key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    return sign


def _never_sign(_data: bytes) -> bytes:
    raise AssertionError("the hashing Builder must never sign")


def _context(callback: Callable[[bytes], bytes], chain_pem: bytes,
             reserve: int = SIGNATURE_RESERVE_BYTES) -> c2pa.Context:
    certs = (reserve_text(reserve) + chain_pem).decode("ascii")
    signer = c2pa.Signer.from_callback(callback=callback, alg=c2pa.C2paSigningAlg.ES256,
                                       certs=certs, tsa_url=None)
    settings = c2pa.Settings.from_dict({
        "builder": {"thumbnail": {"enabled": False}},
        "verify": {"verify_after_sign": False, "remote_manifest_fetch": False,
                   "ocsp_fetch": False},
    })
    return c2pa.Context(settings=settings, signer=signer)


def builder(definition: dict[str, Any], callback: Callable[[bytes], bytes],
            chain_pem: bytes) -> c2pa.Builder:
    return c2pa.Builder(json.dumps(definition), context=_context(callback, chain_pem))


def placeholder(b: c2pa.Builder, media_type: str) -> bytes:
    return _bytes(_lib.c2pa_builder_placeholder, b, media_type)


def sign_embeddable(b: c2pa.Builder, media_type: str) -> bytes:
    return _bytes(_lib.c2pa_builder_sign_embeddable, b, media_type)


# --------------------------------------------------------------------------------------
# Computing the hard binding the way a capturing device does (c2pa-rs's own hasher)
# --------------------------------------------------------------------------------------

def hash_assertion_in(blob: bytes) -> dict[str, Any]:
    """The one hash assertion in a serialised store, read from its own CBOR content box."""
    found = []
    at = blob.find(b"cbor", 4)
    while at != -1:
        size = int.from_bytes(blob[at - 4:at], "big")
        if 8 < size <= len(blob) - (at - 4):
            try:
                obj = cbor2.loads(blob[at + 4:at - 4 + size])
            except Exception:  # noqa: BLE001 - not a CBOR box after all
                obj = None
            if isinstance(obj, dict) and "exclusions" in obj and isinstance(obj.get("hash"), bytes):
                found.append(obj)
        at = blob.find(b"cbor", at + 1)
    if len(found) != 1:
        raise RuntimeError(f"{len(found)} hash assertions in the serialised store, not one")
    return found[0]


def bmff_merkle_binding(data: bytes, binding: dict[str, Any], chain_pem: bytes,
                        ) -> tuple[bytes, list[bytes]]:
    """BMFF hash and Merkle leaves computed by c2pa-rs, mdat fed in chunks."""
    definition = {"title": "hasher", "assertions": [
        {"label": "c2pa.actions.v2", "data": {"actions": [{
            "action": "c2pa.created", "digitalSourceType":
                "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"}]}},
        binding]}
    b = builder(definition, _never_sign, chain_pem)
    handle = _handle(b)
    _check(_lib.c2pa_builder_set_fixed_size_merkle(handle, MERKLE_CHUNK_BYTES // 1024))
    from tv_jumbf import boxes

    mdats = [(box.start + box.header, box.end - box.start - box.header, box.header == 16)
             for box in boxes(data) if box.kind == "mdat"]
    for mdat_id, (start, length, large) in enumerate(mdats):
        pos = start
        while pos < start + length:
            chunk = data[pos:min(pos + 1024 * 1024, start + length)]
            _check(_lib.c2pa_builder_hash_mdat_bytes(handle, mdat_id, chunk, len(chunk), large))
            pos += len(chunk)
    stream = c2pa.Stream(io.BytesIO(data))
    try:
        _check(_lib.c2pa_builder_update_hash_from_stream(
            handle, b"video/mp4", ctypes.cast(stream._stream, ctypes.c_void_p)))
    finally:
        stream.close()
    computed = hash_assertion_in(placeholder(b, "video/mp4"))
    return bytes(computed["hash"]), [bytes(h) for h in computed["merkle"][0]["hashes"]]


# --------------------------------------------------------------------------------------
# Reading back (the generator's own validation of every vector)
# --------------------------------------------------------------------------------------

def read(data: bytes, media_type: str, anchors_pem: str | None) -> dict[str, Any]:
    """c2pa-rs's report. Trust: ``anchors_pem`` as the ONLY manifest anchor (never a TSA
    anchor); no remote manifest fetch, no OCSP."""
    settings: dict[str, Any] = {"verify": {"verify_trust": bool(anchors_pem),
                                           "remote_manifest_fetch": False,
                                           "ocsp_fetch": False}}
    if anchors_pem:
        settings["trust"] = {"anchors": [{"trust_kind": "manifest",
                                          "trust_anchors": anchors_pem}]}
    context = c2pa.Context.builder().with_settings(c2pa.Settings.from_dict(settings)).build()
    try:
        with c2pa.Reader(media_type, stream=io.BytesIO(data), context=context) as reader:
            return json.loads(reader.json())
    except Exception as exc:  # noqa: BLE001 - recorded as the observed outcome
        return {"error": f"{type(exc).__name__}: {exc}"}


def summarize(report: dict[str, Any]) -> dict[str, Any]:
    if "error" in report:
        return {"validation_state": None, "reader_error": report["error"]}
    active = (report.get("validation_results") or {}).get("activeManifest") or {}
    return {"validation_state": report.get("validation_state"),
            "failure_codes": sorted({e.get("code") for e in active.get("failure") or []}),
            "success_codes": sorted({e.get("code") for e in active.get("success") or []})}


def jpeg_app11_body_count(data: bytes) -> int:
    count = 0
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF and data[pos + 1] not in (0xDA, 0xD9):
        length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if data[pos + 1] == 0xEB:
            count += 1
        pos += 2 + length
    return count
