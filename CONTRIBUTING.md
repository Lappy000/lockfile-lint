# Contributing

## Development setup

```bash
git clone https://github.com/Lappy000/lockfile-lint.git
cd lockfile-lint
python -m venv .venv
.venv/bin/pip install -e ".[dev]"      # Windows: .venv\Scripts\pip
```

Before opening a pull request:

```bash
pytest tests/
ruff check src/ tests/ scripts/
ruff format --check src/ tests/ scripts/
```

CI runs exactly these on every push, on Python 3.9 through 3.13. Ruff is pinned
in the `[dev]` extra so local and CI results agree.

## Design rules

These are the properties the project refuses to trade away. A change that breaks
one of them needs to say why in its description.

**A scan must never claim success it did not have.** If a lockfile cannot be
parsed, the run is not clean. If a rule name is unknown, that is an error, not a
request to run zero rules. Every exit-0 path has to correspond to a lockfile
that was actually evaluated.

**Advisory data comes from advisories.** No package name or version is added to
`src/lockfile_lint/malicious_db.py` by hand. Run
`python scripts/update_malicious_db.py`, which reads GitHub Advisory Database
and NVD and refuses to emit anything that is not a concrete version. The script's
`--check` flag fails when the committed module no longer matches the sources.

**Exact versions, not ranges.** A lockfile pins one version. A range would flag
clean releases of an affected package, and a false positive teaches people to
ignore the tool.

**New behaviour ships with a test that fails without it.** The test suite is
small and fast; keep it that way by testing behaviour through the CLI and the
rule engine rather than private helpers.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): a type
(`feat`, `fix`, `docs`, `ci`, `test`, `refactor`, `chore`), an imperative summary
under 72 characters, and a body that explains *why* when the change is not
self-evident. Breaking changes add `BREAKING CHANGE:` in the footer.

## Adding a rule

1. Add the rule to `RULES` in `src/lockfile_lint/formatter.py` with its default
   severity and a one-line description. This table is the single source of
   truth: `--list-rules` and the SARIF rule catalog are generated from it.
2. Add a `_rule_<name>` method to `RuleEngine` in `src/lockfile_lint/rules.py`
   and register it in the engine's method table.
3. Add the rule to the table in `README.md`.
4. Add tests: one where the rule fires, one where it stays quiet on a similar
   but benign input.

## Adding a lockfile format

1. Add the filename to `Scanner.LOCKFILE_NAMES` and a parser in
   `src/lockfile_lint/scanner.py` returning a `ParsedLockfile`.
2. Add a fixture under `tests/` carrying the same malicious pin as the other
   formats, so every parser is proven to surface it.
3. Update the table in `README.md`.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open a public issue for a vulnerability.
