"""The verifier's result model: individual checks, an overall verdict and a report.

Every check ends in exactly one :class:`Status`. A check that could not be completed is never
``PASS``. The overall :class:`Verdict` is computed from the checks by ``verify.py``; it is
``VERIFIED`` only when every mandatory check passed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    """Outcome of one check."""

    # The check was performed and succeeded.
    PASS = "PASS"  # nosec B105
    FAIL = "FAIL"                      # the check was performed and failed
    NOT_AVAILABLE = "NOT_AVAILABLE"    # the evidence needed for the check is not present
    NOT_CHECKED = "NOT_CHECKED"        # not performed (an earlier failure, or a mode such as offline)
    UNSUPPORTED = "UNSUPPORTED"        # a version or algorithm this verifier does not support
    INDETERMINATE = "INDETERMINATE"    # performed, but no conclusion (e.g. a mirror outage)


class Verdict(str, Enum):
    """Overall result for one file."""

    VERIFIED = "VERIFIED"
    ALTERED_OR_DAMAGED = "ALTERED_OR_DAMAGED"
    OTHER_SIGNER = "OTHER_SIGNER"
    NO_CREDENTIALS = "NO_CREDENTIALS"
    UNREADABLE = "UNREADABLE"
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    INDETERMINATE = "INDETERMINATE"
    ERROR = "ERROR"


VERDICT_TEXT: dict[Verdict, str] = {
    Verdict.VERIFIED: "VERIFIED -- Signed by OneTime, unchanged since capture.",
    Verdict.ALTERED_OR_DAMAGED: (
        "NOT VERIFIED -- This file was changed after OneTime signed it, or it is damaged."),
    Verdict.OTHER_SIGNER: (
        "NOT VERIFIED -- Signed by someone other than OneTime. This says nothing about whether "
        "the file was altered."),
    Verdict.NO_CREDENTIALS: (
        "NOT VERIFIED -- No OneTime signature found. This does not mean the file is fake, "
        "altered or AI-generated: many apps and websites remove Content Credentials."),
    Verdict.UNREADABLE: "NOT VERIFIED -- This file's Content Credentials could not be read.",
    Verdict.UNSUPPORTED_FORMAT: "NOT VERIFIED -- This file type is not one OneTime signs.",
    Verdict.INDETERMINATE: (
        "INDETERMINATE -- The available evidence does not allow a conclusion. See the checks below."),
    Verdict.ERROR: "ERROR -- The verifier could not complete. Nothing was concluded about the file.",
}

EXIT_CODES: dict[Verdict, int] = {
    Verdict.VERIFIED: 0,
    Verdict.ALTERED_OR_DAMAGED: 1,
    Verdict.OTHER_SIGNER: 2,
    Verdict.NO_CREDENTIALS: 3,
    Verdict.UNSUPPORTED_FORMAT: 3,
    Verdict.INDETERMINATE: 4,
    Verdict.UNREADABLE: 5,
    Verdict.ERROR: 70,
}
EXIT_USAGE = 64


@dataclass
class Check:
    """One verification step and its outcome."""

    id: str
    title: str
    status: Status
    code: str | None = None
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["status"] = self.status.value
        return out


@dataclass
class Report:
    """Everything the verifier established about one file."""

    verifier: dict[str, Any]
    media: dict[str, Any]
    trust: dict[str, Any]
    mode: str
    checks: list[Check] = field(default_factory=list)
    statements: dict[str, Any] = field(default_factory=dict)
    verdict: Verdict = Verdict.ERROR
    warnings: list[str] = field(default_factory=list)

    @property
    def verdict_text(self) -> str:
        return VERDICT_TEXT[self.verdict]

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.verdict]

    def check(self, check_id: str) -> Check | None:
        for item in self.checks:
            if item.id == check_id:
                return item
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": "onetime.verifier-report/1",
            "verifier": self.verifier,
            "mode": self.mode,
            "media": self.media,
            "trust": self.trust,
            "verdict": self.verdict.value,
            "verdict_text": self.verdict_text,
            "exit_code": self.exit_code,
            "checks": [c.to_dict() for c in self.checks],
            "statements": self.statements,
            "warnings": list(self.warnings),
        }


__all__ = ["Check", "EXIT_CODES", "EXIT_USAGE", "Report", "Status", "VERDICT_TEXT", "Verdict"]
