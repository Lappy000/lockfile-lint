"""CLI entry point for lockfile-lint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from lockfile_lint import __version__
from lockfile_lint.config import ConfigError, LintConfig
from lockfile_lint.formatter import RULES, format_sarif
from lockfile_lint.malicious_db import DB_VERSION
from lockfile_lint.rules import RuleEngine, UnknownRuleError
from lockfile_lint.scanner import Scanner

EXIT_OK = 0
EXIT_WARNING = 1
EXIT_CRITICAL = 2
EXIT_USAGE = 64


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockfile-lint",
        description="Fast lockfile security scanner for npm/pnpm/yarn projects",
    )
    parser.add_argument("path", nargs="?", default=".", help="Project directory to scan")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", dest="json_output", help="JSON output")
    output.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        help="Output format (default: text). 'sarif' targets GitHub Code Scanning",
    )
    parser.add_argument("--strict", action="store_true", help="Treat warnings as errors")
    parser.add_argument(
        "--rules",
        nargs="*",
        default=None,
        help="Specific rules to run (default: all). See --list-rules",
    )
    parser.add_argument(
        "--ignore-packages",
        nargs="*",
        default=None,
        help="Package names to ignore",
    )
    parser.add_argument(
        "--trusted-registry",
        nargs="*",
        default=None,
        dest="trusted_registries",
        help="Additional registry hostnames to trust",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Explicit config file (default: auto-discover .lockfile-lint.json or pyproject.toml)",
    )
    parser.add_argument("--list-rules", action="store_true", help="List available rules and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _print_rules() -> None:
    width = max(len(r) for r in RULES)
    for rule_id, (severity, description) in RULES.items():
        print(f"{rule_id:<{width}}  {severity:<8}  {description}")
    print(f"\ndatabase: {DB_VERSION}")


def _load_config(args: argparse.Namespace, project_path: Path) -> tuple[LintConfig, str | None]:
    """Return (config, error). CLI flags win over config-file values.

    A config file that is present but invalid is an error rather than a silent
    fallback to defaults: a team that pins ``strict: true`` must not have it
    ignored because of a typo.
    """
    try:
        if args.config is not None:
            if not args.config.is_file():
                return LintConfig(), f"config file not found: {args.config}"
            config = LintConfig.from_file(args.config)
        else:
            config = LintConfig.discover(project_path) or LintConfig()
    except ConfigError as exc:
        return LintConfig(), str(exc)

    # Flags override the file. argparse defaults are None so "not given" is detectable.
    if args.rules is not None:
        config.rules = args.rules
    if args.ignore_packages is not None:
        config.ignore_packages = set(args.ignore_packages)
    if args.strict:
        config.strict = True
    return config, None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        _print_rules()
        return EXIT_OK

    output_format = args.format or ("json" if args.json_output else "text")

    project_path = Path(args.path).resolve()
    if not project_path.is_dir():
        print(f"error: {project_path} is not a directory", file=sys.stderr)
        return EXIT_USAGE

    config, config_error = _load_config(args, project_path)
    if config_error:
        print(f"error: {config_error}", file=sys.stderr)
        return EXIT_USAGE

    try:
        engine = RuleEngine(
            enabled_rules=config.rules,
            ignore_packages=set(config.ignore_packages),
            trusted_registries=set(config.trusted_registries) | set(args.trusted_registries or ()),
        )
    except UnknownRuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    scanner = Scanner(project_path)
    lockfiles = scanner.discover_lockfiles()

    if not lockfiles:
        print(f"no lockfiles found in {project_path}", file=sys.stderr)
        return EXIT_OK

    all_findings: list[dict] = []
    sarif_findings: list[dict] = []
    scanned_lockfiles: list[Path] = []
    errors: list[dict] = []
    for lockfile in lockfiles:
        parsed = scanner.parse_lockfile(lockfile)
        if parsed is None:
            errors.append({"path": str(lockfile), "message": "failed to parse lockfile"})
            print(f"error: failed to parse lockfile: {lockfile}", file=sys.stderr)
            continue
        findings = engine.run(parsed)
        all_findings.extend(findings)
        for finding in findings:
            sarif_findings.append(
                {**finding, "lockfile": str(lockfile), "project_root": str(project_path)}
            )
        scanned_lockfiles.append(lockfile)

    if output_format == "sarif":
        report = format_sarif(sarif_findings)
        report["runs"][0]["properties"] = {
            "rules": engine.enabled_rule_names,
            "maliciousDatabaseVersion": DB_VERSION,
        }
        print(json.dumps(report, indent=2))
    elif output_format == "json":
        print(
            json.dumps(
                {
                    "findings": all_findings,
                    "scanned": len(scanned_lockfiles),
                    "errors": errors,
                    "rules": engine.enabled_rule_names,
                    "db_version": DB_VERSION,
                },
                indent=2,
            )
        )
    else:
        _print_findings(all_findings, scanned_lockfiles, incomplete=bool(errors))

    has_critical = any(f["severity"] == "critical" for f in all_findings)
    has_warning = any(f["severity"] == "warning" for f in all_findings)

    if has_critical:
        return EXIT_CRITICAL
    if errors or (has_warning and config.strict):
        return EXIT_WARNING
    return EXIT_OK


def _print_findings(
    findings: list[dict], lockfiles: list[Path], *, incomplete: bool = False
) -> None:
    print(f"scanned {len(lockfiles)} lockfile(s)\n")

    if incomplete:
        print("scan incomplete: one or more lockfiles could not be parsed\n")
    if not findings:
        if not incomplete:
            print("\033[32m✓ no issues found\033[0m")
        return

    critical = [f for f in findings if f["severity"] == "critical"]
    warnings = [f for f in findings if f["severity"] == "warning"]
    info = [f for f in findings if f["severity"] == "info"]

    if critical:
        print(f"\033[31m✗ {len(critical)} critical issue(s)\033[0m")
        for f in critical:
            print(f"  [{f['rule']}] {f['message']}")
            if f.get("package"):
                print(f"    package: {f['package']}")
            if f.get("details"):
                print(f"    details: {f['details']}")
        print()

    if warnings:
        print(f"\033[33m! {len(warnings)} warning(s)\033[0m")
        for f in warnings:
            print(f"  [{f['rule']}] {f['message']}")
            if f.get("package"):
                print(f"    package: {f['package']}")
        print()

    if info:
        print(f"\033[36mi {len(info)} info\033[0m")
        for f in info:
            print(f"  [{f['rule']}] {f['message']}")
        print()


if __name__ == "__main__":
    sys.exit(main())
