# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-05

### Fixed

- **SARIF artifact paths are now relative to the repository root.** 0.2.0 made
  them relative to the scanned project. Those are the same thing only when the
  project *is* the repository; when the scan targets a subdirectory of a
  checkout (CI scanning `examples/`, a package in a monorepo) the resulting URI
  pointed at a file that does not exist at that path, and GitHub Code Scanning
  showed the alert with no file attached to it. The formatter now looks for the
  nearest `.git` and resolves against that, falling back to the project root
  when there is no repository.

## [0.2.0] - 2026-12-05

### Fixed

- **pnpm v6+ identifiers with resolved peers were never matched.** pnpm writes
  package ids like `/pkg@1.2.3(react@19.1.0)`; the peer suffix was kept as part
  of the version, so no exact-version comparison could succeed for such an
  entry. A malicious pin on any package that has a peer dependency - which
  includes every React-facing library - scanned clean.
- **The malicious-package rule now matches real advisory data.** In 0.1.0 the
  `@tanstack/*` entries carried package names and version numbers that do not
  exist in [GHSA-g7cv-rxg3-hmpx](https://github.com/advisories/GHSA-g7cv-rxg3-hmpx):
  16 of the 18 packages were not part of the compromise at all, and the two that
  were had the wrong versions. A lockfile pinning a genuinely malicious release
  such as `@tanstack/react-router@1.169.5` was reported as clean.
- An unknown `--rules` name selected zero rules and the scan then printed
  "no issues found". It is now a usage error (exit 64) naming the bad rule.
- A present-but-invalid config file no longer falls back to defaults silently.
- `pyproject.toml` config is now read on Python 3.9 and 3.10 (`tomli` is declared
  as a conditional dependency instead of being imported opportunistically).
- The SARIF driver version is taken from the package instead of a hard-coded
  `0.1.0`.

### Added

- Malicious-package database regenerated from primary sources:
  [GHSA-g7cv-rxg3-hmpx](https://github.com/advisories/GHSA-g7cv-rxg3-hmpx) and
  [CVE-2026-45321](https://nvd.nist.gov/vuln/detail/CVE-2026-45321) (NVD). It now
  covers 169 npm packages / 341 versions, up from 18 + a typosquat list.
- `scripts/update_malicious_db.py` regenerates that database from the live
  advisories and refuses to emit anything that is not a concrete version.
  `--check` reports staleness.
- Each `malicious-package` finding names the advisory it comes from.
- `--format text|json|sarif`. SARIF output is accepted by GitHub Code Scanning;
  every rule is declared in the report, not only those that fired.
- Config files: `.lockfile-lint.json`, `.lockfile-lintrc` and
  `[tool.lockfile-lint]` in `pyproject.toml`. Keys: `rules`, `ignore_packages`,
  `trusted_registries`, `strict`. CLI flags override the file. `--config` selects
  a file explicitly.
- `trusted_registries` is honoured (the key existed in 0.1.0 but nothing read
  it). `--trusted-registry` sets it from the command line.
- `--list-rules` prints the rule catalog with severities and descriptions.
- JSON reports include `rules` (the rules that ran) and `db_version`.
- Exit code 64 for usage errors, distinct from 1 (scan warning / parse failure).
- CI: Python 3.13 added to the matrix, Ruff covers `tests/` and `scripts/`, and
  a build job verifies the wheel and sdist build.
- Code Scanning workflow that uploads SARIF from a self-scan.

### Removed

- 30 auto-generated stub modules under `src/` that belonged to a different
  project and were imported by nothing (`src/notify/Telegram_alert_integration.py`,
  `src/implement_subdomain_enumeration_module_12.py`, port-scanner constants, …).
- Three generated placeholder documents under `docs/` containing non-working
  examples.
- `src/lockfile_lint/malicious_db_ext.py`. It was never imported by the rule
  engine and its "Mistral / UiPath / OpenSearch" entries did not match NVD.
- Two test modules whose 15 tests asserted only `True`.

## [0.1.0] - 2026-05-16

### Added

- Initial release
- npm lockfile parser (v1, v2, v3 format support)
- pnpm-lock.yaml parser
- yarn.lock v1 parser
- 8 security rules: malicious-package, untrusted-registry, missing-integrity,
  suspicious-url, git-dependency, http-registry, mixed-registries, empty-version
- CLI with `--json`, `--strict`, `--rules` flags
- Exit code 2 for critical issues, 1 for warnings in strict mode
