# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for a security problem.

Report it privately through GitHub: **Security → Report a vulnerability** on this
repository, or <https://github.com/Lappy000/lockfile-lint/security/advisories/new>.

Include what you found, how to reproduce it, and its impact. You will get an
acknowledgement within 72 hours. If a fix is warranted, a patch release is issued
and the reporter is credited in `CHANGELOG.md` unless they prefer otherwise.

## What counts

lockfile-lint is a security tool, so two classes of bug matter more here than
they would elsewhere:

- **A false negative with a concrete cause.** A lockfile that pins a package
  version listed as malicious in a published advisory and is reported as clean.
  Include the advisory id and the exact `name@version`.
- **A scan that reports success without scanning.** Any input that makes the
  tool exit 0 or print "no issues found" without having evaluated the lockfile.

Out of scope: a malicious package that is simply not in the advisory database
yet (see below), and findings from `untrusted-registry` / `missing-integrity`
that you consider too strict for your project — those are configurable.

## About the malicious-package database

The database is a list of exact `name@version` pairs taken from published
advisories. It is regenerated with `python scripts/update_malicious_db.py` and
is only as current as its last run. If a new advisory is published and the
database has not caught up, that is a data refresh, not a code vulnerability —
a pull request running the script is the right fix.

## Supported versions

Only the `main` branch receives fixes.
