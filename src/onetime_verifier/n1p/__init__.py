"""N1-P: OneTime's long-term proof that a manifest store existed by a Hedera consensus time.

Status: implemented and rehearsed on a staging test topic; NOT deployed in production. The
production trust's ``n1p`` section is ``null`` and OneTime publishes no N1-P trust material,
so with the built-in trust every anchor-dependent N1-P check is UNSUPPORTED.

Entry point: :func:`verify_n1p`. The trust section's format: :mod:`.trust`. The byte formats:
:mod:`.commitment` (commitment, sealed head), :mod:`.merkle` (RFC 6962), :mod:`.package`
(``onetime.proof-package/2``), :mod:`.anchor` (``onetime.hedera.anchor/1``, ``/2``, ``/3``),
:mod:`.topic_keys` (the submit-key period rule) and :mod:`.hedera` (mirror reads, quorum and
the topic running hash v3; the only module that opens a network connection, online only).
"""

from __future__ import annotations

from .trust import N1PTrust, N1PTrustError, parse_n1p_trust
from .verify import CHECK_IDS, N1PResult, verify_n1p

__all__ = ["CHECK_IDS", "N1PResult", "N1PTrust", "N1PTrustError", "parse_n1p_trust",
           "verify_n1p"]
