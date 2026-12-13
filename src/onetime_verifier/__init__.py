"""Independent verifier for photos and videos captured with OneTime.

Don't just trust us. Verify it yourself.

    >>> from onetime_verifier import verify_file
    >>> report = verify_file("photo.jpg")
    >>> report.verdict_text
    'VERIFIED -- Signed by OneTime, unchanged since capture.'
"""

from __future__ import annotations

__version__ = "0.1.0"

from .result import Check, Report, Status, Verdict
from .trust import TrustError, load_trust
from .verify import verify_file

__all__ = ["Check", "Report", "Status", "TrustError", "Verdict", "__version__", "load_trust",
           "verify_file"]
