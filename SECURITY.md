# Security policy

The verifier exists so that nobody has to take OneTime's word for anything. A flaw that makes
it accept something it should refuse is the most serious kind of bug this project can have,
and we want to hear about it.

## Reporting a vulnerability

Please report privately, not in a public issue:

- **GitHub private vulnerability reporting** -- the "Report a vulnerability" button under this
  repository's Security tab; or
- **e-mail** -- support@onetime-verify.io, with "Security" in the subject.

Include what you found, the version (`onetime-verify --version`), and a file or steps that
reproduce it. Please do not send real people's photos or videos; a synthetic file is enough.

We will acknowledge a report within 5 business days, keep you informed while we work on it,
and credit you when the fix is published unless you ask us not to.

## In scope

- The verifier in this repository: anything that makes it report `VERIFIED` (or any `PASS`)
  when it should not, crash or hang on crafted input, read or write outside its own temporary
  files, open a network connection in offline mode, or trust anything not in its trust
  material.
- The specifications in `specification/`: a construction that does not provide the property
  the specification claims.
- The published trust material in `src/onetime_verifier/trust/production/`.

## Out of scope here

OneTime's apps, website and services are not part of this repository. Please report issues in
them to the same address; they are handled under the same process.

## Supported versions

Security fixes are made to the latest release. Trust material (certificates and keys) is
updated in new releases; always use the latest one.
