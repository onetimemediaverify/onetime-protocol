# Using the verifier from Python

The command-line tool is a thin wrapper around a small Python API. The package's import name is
`onetime_verifier`.

    from onetime_verifier import verify_file, load_trust, Report, Check, Status, Verdict, TrustError

## Quick start

    from onetime_verifier import verify_file, Verdict

    report = verify_file("photo.jpg")
    print(report.verdict_text)
    if report.verdict is Verdict.VERIFIED:
        ...

`verify_file` uses OneTime's built-in production trust unless you pass another, runs offline
unless you ask otherwise, and never uploads anything.

## `load_trust(path=None) -> TrustStore`

Loads a trust directory (`specification/06-certificates-and-trust.md`). With no argument it
loads the built-in production trust material.

    from onetime_verifier import load_trust, TrustError

    trust = load_trust()                       # built-in production trust
    test_trust = load_trust("path/to/trust")   # a directory holding trust.json

It raises `TrustError` when the material is not exactly well formed; the verifier refuses to run
on trust it does not fully understand. Loading checks every file, so load once and pass the
result to every `verify_file` call.

Useful attributes of the returned `TrustStore`: `profile` (`"production"`, `"test"` or
`"custom"`), `environment`, `builtin`, `is_builtin_production`, `path`, `digest`, and
`summary()`, the dictionary the report records under `trust`.

## `verify_file(path, *, proof=None, trust=None, online=False, now=None, transport=None) -> Report`

Verifies one file and returns a `Report`. It never raises for bad input: an unreadable,
malformed or hostile file produces a report with the appropriate verdict, and an unexpected
internal error produces the verdict `ERROR`.

| Parameter | Meaning |
|---|---|
| `path` | A JPEG, an MP4, or the OneTime app's share ZIP (`str` or `pathlib.Path`). The type is identified from the bytes. |
| `proof` | Optional path of a long-term proof package. OneTime does not issue these in production yet. |
| `trust` | A `TrustStore` from `load_trust`. Default: the built-in production trust, loaded on each call. |
| `online` | `True` lets the proof-package check read a public ledger mirror node. Default `False`: no network connection is opened. |
| `now` | A timezone-aware `datetime` used as "now" for `certificate.validity` and the proof-package check. Default: the current UTC time. |
| `transport` | Online mode only: the object that performs the mirror-node requests of the long-term proof check, with a method `get(url, *, timeout, max_bytes)` (`onetime_verifier.n1p.hedera.Transport`). Default: HTTPS through the standard library, with certificates verified. `onetime_verifier.n1p.hedera.RecordedTransport` replays recorded answers for tests (`specification/16-hedera-anchoring.md`). |

Example: check a file as of a given date.

    from datetime import datetime, timezone

    report = verify_file("photo.jpg", trust=trust,
                         now=datetime(2027, 1, 1, tzinfo=timezone.utc))

The C2PA validator also consults the computer's clock for its own certificate checks; `now`
does not change that.

## `Report`

| Attribute | Type | Content |
|---|---|---|
| `verdict` | `Verdict` | the overall result |
| `verdict_text` | `str` | the sentence for the verdict, e.g. `"VERIFIED -- Signed by OneTime, unchanged since capture."` |
| `exit_code` | `int` | the command-line exit code for the verdict |
| `checks` | `list[Check]` | every check, in the order of `specification/11-verification-procedure.md` |
| `statements` | `dict` | what OneTime signed about the capture; empty unless the signer, the classical signature and the assertions all passed |
| `media` | `dict` | `input`, and when known `media_type`, `size`, `sha256`; for a share ZIP `container`, `entry`, `readme_present` |
| `trust` | `dict` | the trust material used |
| `verifier` | `dict` | `name`, `version`, and `c2pa_sdk` when the C2PA validator ran |
| `mode` | `str` | `"offline"` or `"online"` |
| `warnings` | `list[str]` | e.g. non-production trust material, unclassified C2PA codes |

Methods:

- `report.check(check_id) -> Check | None` returns one check by id, e.g.
  `report.check("signature.post_quantum")`.
- `report.to_dict() -> dict` returns the report in the format `onetime.verifier-report/1`, the
  same structure `onetime-verify --json` prints. To serialise it, use
  `json.dumps(report.to_dict(), default=str)`, as the command-line tool does.

## `Check`

| Attribute | Type | Content |
|---|---|---|
| `id` | `str` | e.g. `"media.integrity"` |
| `title` | `str` | e.g. `"Media unchanged since signing"` |
| `status` | `Status` | `PASS`, `FAIL`, `NOT_AVAILABLE`, `NOT_CHECKED`, `UNSUPPORTED` or `INDETERMINATE` |
| `code` | `str` or `None` | a stable result code, e.g. `"pq.signature_valid"` |
| `summary` | `str` | one sentence for people |
| `details` | `dict` | machine-readable details, such as the C2PA validator's codes |

`check.to_dict()` returns it as a dictionary.

## `Status` and `Verdict`

Both are string enumerations, so they compare equal to their names:

    report.verdict is Verdict.VERIFIED      # True for a verified file
    report.verdict == "VERIFIED"            # also True
    report.check("media.integrity").status is Status.PASS

`Verdict` values: `VERIFIED`, `ALTERED_OR_DAMAGED`, `OTHER_SIGNER`, `NO_CREDENTIALS`,
`UNREADABLE`, `UNSUPPORTED_FORMAT`, `INDETERMINATE`, `ERROR`. The sentence and exit code for each
are in `onetime_verifier.result.VERDICT_TEXT` and `onetime_verifier.result.EXIT_CODES`.

## Example: a batch check

    import json
    from pathlib import Path
    from onetime_verifier import load_trust, verify_file, Verdict

    trust = load_trust()
    for path in sorted(Path("incoming").glob("*")):
        report = verify_file(path, trust=trust)
        print(f"{path.name}: {report.verdict.value}")
        if report.verdict is not Verdict.VERIFIED:
            failed = [c.id for c in report.checks if c.status.value == "FAIL"]
            print("  failed checks:", ", ".join(failed) or "none")
        Path(f"{path.name}.report.json").write_text(
            json.dumps(report.to_dict(), indent=2, default=str), encoding="utf-8")

Present results with their verdict text. A verdict other than `VERIFIED` must not be described
as "fake": `NO_CREDENTIALS`, for example, can simply mean that an app or website removed the
Content Credentials.
