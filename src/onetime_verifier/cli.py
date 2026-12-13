"""Command line: ``onetime-verify FILE [PROOF_PACKAGE]``.

Exit codes::

    0  VERIFIED             signed by OneTime, unchanged since capture
    1  ALTERED_OR_DAMAGED   changed after signing, or damaged
    2  OTHER_SIGNER         signed by someone other than OneTime
    3  NO_CREDENTIALS       no OneTime signature (or a file type OneTime does not sign)
    4  INDETERMINATE        the evidence does not allow a conclusion
    5  UNREADABLE           the Content Credentials could not be read
    64 usage error          70 internal error

Nothing is uploaded. Offline (the default) opens no network connection. ``--online`` lets the
long-term proof check read a public Hedera mirror node; that is corroboration by a third party,
not a proof by itself.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, NoReturn

from . import __version__
from .result import EXIT_CODES, EXIT_USAGE, Report, Status, Verdict
from .trust import TrustError, load_trust
from .verify import verify_file

_STATUS_TEXT = {Status.PASS: "PASS", Status.FAIL: "FAIL", Status.NOT_AVAILABLE: "NOT AVAILABLE",
                Status.NOT_CHECKED: "NOT CHECKED", Status.UNSUPPORTED: "UNSUPPORTED",
                Status.INDETERMINATE: "INDETERMINATE"}
#: The checks a non-verbose report shows.
_SUMMARY = ("media.integrity", "signature.classical", "assertions.integrity", "certificate.chain",
            "certificate.validity", "signature.post_quantum", "identity.disclosure",
            "device.attestation", "timestamp.trusted")


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def _parser() -> argparse.ArgumentParser:
    p = _Parser(prog="onetime-verify",
                description="Check a photo or video captured with OneTime, independently and "
                            "offline. Don't just trust us. Verify it yourself.",
                epilog="Exit codes: 0 verified, 1 altered or damaged, 2 another signer, 3 no "
                       "OneTime signature, 4 indeterminate, 5 unreadable, 64 usage, 70 error.")
    p.add_argument("file", help="a JPEG or MP4 file, or the OneTime app's share ZIP")
    p.add_argument("proof", nargs="?", help="optional long-term proof package (JSON)")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="print the full report as JSON")
    out.add_argument("-v", "--verbose", action="store_true", help="show every check and its details")
    net = p.add_mutually_exclusive_group()
    net.add_argument("--offline", action="store_true",
                     help="never use the network (the default)")
    net.add_argument("--online", action="store_true",
                     help="let the proof-package check read a public Hedera mirror node")
    p.add_argument("--trust", metavar="DIR",
                   help="use this trust directory instead of OneTime's built-in production trust")
    p.add_argument("--version", action="version",
                   version=f"onetime-verify {__version__}")
    return p


def _clean(value: Any) -> str:
    """Printable text only: a file's contents must never drive the terminal."""
    text = str(value)
    return "".join(c if (c >= " " and not 0x7F <= ord(c) <= 0x9F) else "?" for c in text)


def _human(report: Report, verbose: bool) -> str:
    lines = [f"OneTime Verifier {__version__} ({report.mode})"]
    for warning in report.warnings:
        lines.append(f"WARNING: {_clean(warning)}")
    m = report.media
    described = ", ".join(_clean(x) for x in (m.get("media_type"),
                                              f"{m['size']:,} bytes" if "size" in m else None)
                          if x)
    lines.append(f"File:    {_clean(m.get('input'))}" + (f" ({described})" if described else ""))
    if m.get("entry"):
        lines.append(f"         from the share ZIP entry {_clean(m['entry'])}")
    if m.get("sha256"):
        lines.append(f"SHA-256: {m['sha256'][7:]}")
    lines += ["", report.verdict_text, ""]
    shown = report.checks if verbose else [c for c in report.checks
                                           if c.id in _SUMMARY or c.id.startswith(("n1p.",
                                                                                   "historical."))
                                           or c.status in (Status.FAIL, Status.UNSUPPORTED)]
    if report.verdict in (Verdict.NO_CREDENTIALS, Verdict.UNSUPPORTED_FORMAT,
                          Verdict.UNREADABLE) and not verbose:
        shown = [c for c in report.checks if c.status != Status.NOT_CHECKED]
    validity = report.check("certificate.validity")
    if not verbose and validity is not None and validity.status == Status.PASS:
        # Historical validity only matters once the certificate is no longer valid.
        shown = [c for c in shown if c.code != "historical.no_proof"]
    for check in shown:
        lines.append(f"  {_STATUS_TEXT[check.status]:<14} {check.title}")
        if verbose or check.status in (Status.FAIL, Status.UNSUPPORTED, Status.INDETERMINATE):
            if check.summary:
                lines.append(f"  {'':<14}   {_clean(check.summary)}")
        if verbose:
            if check.code:
                lines.append(f"  {'':<14}   code: {_clean(check.code)}")
            for key, value in check.details.items():
                lines.append(f"  {'':<14}   {_clean(key)}: {_clean(_flat(value))}")
    if report.statements:
        lines += ["", "What OneTime signed about this capture:"]
        for claim in report.statements.get("claims") or []:
            label = claim.get("label") or claim.get("key")
            value = claim.get("value")
            if label is None or value in (None, ""):
                continue
            klass = f" [{claim['class']}]" if claim.get("class") else ""
            lines.append(f"  {_clean(label)}: {_clean(_flat(value))}{_clean(klass)}")
        identity = report.statements.get("identity") or {}
        if identity.get("display_name"):
            lines.append(f"  Creator: {_clean(identity['display_name'])}")
    lines += ["", "OneTime verifies where a file came from and that it is unchanged; it does not "
              "judge what the file shows."]
    return "\n".join(lines)


def _flat(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=True, sort_keys=True)
    return str(value)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    args = _parser().parse_args(argv)
    try:
        trust = load_trust(args.trust)
    except TrustError as exc:
        print(f"onetime-verify: the trust material cannot be used: {exc}", file=sys.stderr)
        return EXIT_CODES[Verdict.ERROR]
    report = verify_file(args.file, proof=args.proof, trust=trust, online=bool(args.online))
    if args.json:
        for warning in report.warnings:
            print(f"WARNING: {_clean(warning)}", file=sys.stderr)
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True, default=str))
    else:
        print(_human(report, args.verbose))
    return report.exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
