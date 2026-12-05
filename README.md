# lockfile-lint

[![CI](https://github.com/Lappy000/lockfile-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/Lappy000/lockfile-lint/actions/workflows/ci.yml)
[![Code Scanning](https://github.com/Lappy000/lockfile-lint/actions/workflows/codeql.yml/badge.svg)](https://github.com/Lappy000/lockfile-lint/actions/workflows/codeql.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Fast lockfile security scanner for npm, pnpm and yarn projects. It reads the
lockfile a project actually installs from and reports supply-chain red flags:
known-malicious package versions, unpinned integrity, lookalike package names,
and packages fetched from places they should not come from.

Built in response to the [TanStack supply-chain compromise (CVE-2026-45321)](https://nvd.nist.gov/vuln/detail/CVE-2026-45321).

```
$ lockfile-lint .
scanned 1 lockfile(s)

✗ 1 critical issue(s)
  [malicious-package] known malicious package detected: @tanstack/react-router@1.169.5
    package: @tanstack/react-router
    details: this exact version is listed as malicious (GHSA-g7cv-rxg3-hmpx)

! 3 warning(s)
  [missing-integrity] missing integrity hash
    package: left-pad
```

## Install

```bash
pip install "git+https://github.com/Lappy000/lockfile-lint.git"
```

Requires Python 3.9+. The only runtime dependencies are `pyyaml` (and `tomli` on
Python < 3.11, for `pyproject.toml` config).

## Usage

```bash
lockfile-lint .                                   # scan the current project
lockfile-lint /path/to/project                    # scan a specific project
lockfile-lint . --strict                          # warnings fail the build (exit 1)
lockfile-lint . --rules malicious-package http-registry
lockfile-lint . --ignore-packages @company/internal-pkg
lockfile-lint . --trusted-registry nexus.corp.example
lockfile-lint . --format json                     # machine-readable report
lockfile-lint . --format sarif                    # GitHub Code Scanning
lockfile-lint --list-rules                        # rule catalog
```

`--json` is kept as a short form of `--format json`.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | No critical issues (warnings are tolerated unless `--strict`) |
| 1 | Warnings found with `--strict`, or a lockfile could not be parsed |
| 2 | At least one critical issue |
| 64 | Usage error: unknown rule name, invalid or missing config file, not a directory |

A lockfile that cannot be parsed is never reported as clean: the scan continues
with the other lockfiles, the failure is named on stderr, and JSON reports carry
it in `errors`. An unknown `--rules` name is an error rather than an empty scan,
so a typo cannot turn a compromised lockfile into "no issues found".

## Rules

| Rule | Severity | Description |
|------|----------|-------------|
| `malicious-package` | critical | A pinned `name@version` is listed as malicious in the advisory database |
| `untrusted-registry` | warning | Package resolved from a registry outside the trusted list |
| `missing-integrity` | warning | Package pinned without an integrity (SRI) hash |
| `suspicious-url` | critical | `resolved` points at a tunnel host, loopback address or `file://` |
| `git-dependency` | warning | Package resolved from a git reference (repo-transfer attack surface) |
| `http-registry` | critical | Package resolved over plain HTTP (MITM risk) |
| `mixed-registries` | info | Packages come from both trusted and untrusted registries |
| `empty-version` | warning | Package pinned without a version |

## Configuration

Options can live in `.lockfile-lint.json`, `.lockfile-lintrc` or the
`[tool.lockfile-lint]` table of `pyproject.toml`, next to the lockfile. CLI flags
override the file.

```json
{
  "rules": ["malicious-package", "http-registry", "suspicious-url"],
  "ignore_packages": ["@company/internal-pkg"],
  "trusted_registries": ["nexus.corp.example"],
  "strict": false
}
```

```toml
[tool.lockfile-lint]
rules = ["malicious-package"]
strict = true
```

A config file that is present but invalid (bad JSON, unknown key, wrong type) is
a usage error. It does not fall back to defaults: a team that pinned
`strict = true` must not have it silently ignored because of a typo.

Use `--config path/to/file.json` to point at a config explicitly.

## CI

```yaml
- name: Lockfile security scan
  run: |
    pip install "git+https://github.com/Lappy000/lockfile-lint.git"
    lockfile-lint . --strict --format json > lockfile-report.json
```

Upload to GitHub Code Scanning so findings show up under **Security → Code scanning alerts**:

```yaml
- name: Lockfile security scan
  run: |
    pip install "git+https://github.com/Lappy000/lockfile-lint.git"
    lockfile-lint . --format sarif > lockfile-lint.sarif
    # exit code 2 means findings were written; the upload step is what gates the build
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: lockfile-lint.sarif
```

## Supported lockfiles

| File | Formats |
|------|---------|
| `package-lock.json` | npm v1, v2, v3 |
| `npm-shrinkwrap.json` | v2, v3 |
| `pnpm-lock.yaml` | v5 (`/name/version`) and v6+ (`/name@version`) |
| `yarn.lock` | v1 |

## Malicious package database

Every entry is an exact `name@version` pair taken from a primary source; nothing
is hand-typed or inferred.

| Source | Covers |
|--------|--------|
| [GHSA-g7cv-rxg3-hmpx](https://github.com/advisories/GHSA-g7cv-rxg3-hmpx) | The 42 `@tanstack/*` packages and 84 versions published during the 2026-05-11 compromise |
| [CVE-2026-45321](https://nvd.nist.gov/vuln/detail/CVE-2026-45321) (NVD) | The same incident's wider package list: `@uipath/*`, `@mistralai/*`, `@squawk/*`, `@tallyui/*`, `opensearch` and others — 169 npm packages, 341 versions in total |
| Curated typosquat denylist | 28 lookalike names (`crossenv`, `mongose`, `nodesass`, …), any version |

Two deliberate limits:

- **Exact versions only.** A lockfile pins one concrete version, so a range
  would flag clean releases too. The clean release of an affected package is not
  reported.
- **False negatives are possible, false positives are not the goal.** A package
  absent from the database is simply unknown to it, not vouched for.

Regenerate the module from the live sources:

```bash
python scripts/update_malicious_db.py          # rewrite src/lockfile_lint/malicious_db.py
python scripts/update_malicious_db.py --check  # exit 1 if the database is stale
```

## Development

```bash
python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"   # Windows
python -m venv .venv && .venv/bin/pip install -e ".[dev]"       # macOS / Linux
pytest tests/
ruff check src/ tests/ scripts/
ruff format --check src/ tests/ scripts/
```

CI runs the test suite on Python 3.9–3.13 and the same Ruff checks; Ruff is
pinned in the `[dev]` extra so local and CI enforce identical rules.

## License

MIT
