"""Security rules engine for lockfile analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from lockfile_lint.formatter import RULES
from lockfile_lint.malicious_db import (
    ADVISORY_REF,
    DB_VERSION,
    KNOWN_MALICIOUS,
    TYPOSQUAT_PACKAGES,
)
from lockfile_lint.scanner import ParsedLockfile

__all__ = [
    "ADVISORY_REF",
    "DB_VERSION",
    "KNOWN_MALICIOUS",
    "RULES",
    "SCRIPT_SUSPICIOUS_PREFIXES",
    "SUSPICIOUS_URL_PATTERNS",
    "TRUSTED_REGISTRIES",
    "TYPOSQUAT_PACKAGES",
    "Finding",
    "RuleEngine",
    "UnknownRuleError",
]

# Registries treated as trustworthy unless the project config says otherwise.
TRUSTED_REGISTRIES: set[str] = {
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "npm.pkg.github.com",
    "registry.npmmirror.com",
}

# Suspicious URL patterns in resolved fields
SUSPICIOUS_URL_PATTERNS: list[re.Pattern] = [
    re.compile(r"github\.com/[^/]+/[^/]+#[a-f0-9]{40}"),  # git dep pinned to hash
    re.compile(r"https?://[^/]*\.ngrok\.(io|app)"),
    re.compile(r"https?://[^/]*\.serveo\.net"),
    re.compile(r"https?://[^/]*\.loca\.lt"),
    re.compile(r"https?://localhost[:/]"),
    re.compile(r"https?://127\.0\.0\.1[:/]"),
    re.compile(r"https?://0\.0\.0\.0[:/]"),
    re.compile(r"file://"),
]

# Packages that should never have install scripts
SCRIPT_SUSPICIOUS_PREFIXES: list[str] = [
    "curl ",
    "wget ",
    "powershell ",
    "bash -c",
    "/bin/sh -c",
    "node -e",
    "python -c",
]


class UnknownRuleError(ValueError):
    """Raised when a caller enables a rule that does not exist."""


@dataclass
class Finding:
    rule: str
    severity: str  # critical, warning, info
    message: str
    package: str = ""
    version: str = ""
    details: str = ""

    def to_dict(self) -> dict:
        d = {"rule": self.rule, "severity": self.severity, "message": self.message}
        if self.package:
            d["package"] = self.package
        if self.version:
            d["version"] = self.version
        if self.details:
            d["details"] = self.details
        return d


class RuleEngine:
    """Runs security rules against parsed lockfile data."""

    def __init__(
        self,
        enabled_rules: list[str] | None = None,
        ignore_packages: set[str] | None = None,
        trusted_registries: set[str] | None = None,
    ):
        unknown = set(enabled_rules or ()) - set(RULES)
        if unknown:
            raise UnknownRuleError(
                f"unknown rule(s): {', '.join(sorted(unknown))}. "
                f"Available rules: {', '.join(RULES)}"
            )
        self.ignore_packages = ignore_packages or set()
        self.trusted_registries = TRUSTED_REGISTRIES | set(trusted_registries or ())
        methods: dict[str, Callable[[ParsedLockfile], list[Finding]]] = {
            "malicious-package": self._rule_malicious_package,
            "untrusted-registry": self._rule_untrusted_registry,
            "missing-integrity": self._rule_missing_integrity,
            "suspicious-url": self._rule_suspicious_url,
            "git-dependency": self._rule_git_dependency,
            "http-registry": self._rule_http_registry,
            "mixed-registries": self._rule_mixed_registries,
            "empty-version": self._rule_empty_version,
        }
        selected = enabled_rules or list(RULES)
        self._rules = [(name, methods[name]) for name in selected]

    @property
    def enabled_rule_names(self) -> list[str]:
        return [name for name, _ in self._rules]

    def run(self, lockfile: ParsedLockfile) -> list[dict]:
        findings: list[Finding] = []
        for _rule_name, rule_fn in self._rules:
            findings.extend(rule_fn(lockfile))
        return [f.to_dict() for f in findings if f.package not in self.ignore_packages]

    def _rule_malicious_package(self, lockfile: ParsedLockfile) -> list[Finding]:
        """Flag packages whose exact name@version is in the advisory database."""
        findings = []
        for pkg in lockfile.packages:
            bad_versions = KNOWN_MALICIOUS.get(pkg.name)
            if bad_versions is not None:
                if pkg.version not in bad_versions:
                    # Affected package, but a release that was never malicious.
                    continue
                reference = ADVISORY_REF.get(pkg.name, "curated database")
                details = f"this exact version is listed as malicious ({reference})"
            elif pkg.name in TYPOSQUAT_PACKAGES:
                reference = "curated typosquat denylist"
                details = "this package name is a known typosquat of a popular package"
            else:
                continue
            findings.append(
                Finding(
                    rule="malicious-package",
                    severity="critical",
                    message=f"known malicious package detected: {pkg.name}@{pkg.version}",
                    package=pkg.name,
                    version=pkg.version,
                    details=details,
                )
            )
        return findings

    def _rule_untrusted_registry(self, lockfile: ParsedLockfile) -> list[Finding]:
        """Flag packages resolved from non-standard registries."""
        findings = []
        for pkg in lockfile.packages:
            if pkg.registry and pkg.registry not in self.trusted_registries:
                if not pkg.resolved.startswith("https://github.com"):
                    findings.append(
                        Finding(
                            rule="untrusted-registry",
                            severity="warning",
                            message=f"resolved from untrusted registry: {pkg.registry}",
                            package=pkg.name,
                            version=pkg.version,
                            details=pkg.resolved,
                        )
                    )
        return findings

    def _rule_missing_integrity(self, lockfile: ParsedLockfile) -> list[Finding]:
        """Detect packages without integrity hashes."""
        missing = [pkg for pkg in lockfile.packages if not pkg.integrity and pkg.resolved]
        if len(missing) > 10:
            return [
                Finding(
                    rule="missing-integrity",
                    severity="warning",
                    message=f"{len(missing)} packages lack integrity hashes",
                    details="run `npm audit fix` or regenerate lockfile",
                )
            ]
        findings = []
        for pkg in missing:
            findings.append(
                Finding(
                    rule="missing-integrity",
                    severity="warning",
                    message="missing integrity hash",
                    package=pkg.name,
                    version=pkg.version,
                )
            )
        return findings

    def _rule_suspicious_url(self, lockfile: ParsedLockfile) -> list[Finding]:
        """Detect suspicious URLs in resolved fields."""
        findings = []
        for pkg in lockfile.packages:
            for pattern in SUSPICIOUS_URL_PATTERNS:
                if pattern.search(pkg.resolved):
                    findings.append(
                        Finding(
                            rule="suspicious-url",
                            severity="critical",
                            message="suspicious resolved URL pattern",
                            package=pkg.name,
                            version=pkg.version,
                            details=pkg.resolved,
                        )
                    )
                    break
        return findings

    def _rule_git_dependency(self, lockfile: ParsedLockfile) -> list[Finding]:
        """Flag git:// dependencies (potential for hijacking)."""
        findings = []
        for pkg in lockfile.packages:
            if pkg.resolved.startswith("git://") or pkg.resolved.startswith("git+"):
                findings.append(
                    Finding(
                        rule="git-dependency",
                        severity="warning",
                        message="git dependency — vulnerable to repo transfer attacks",
                        package=pkg.name,
                        version=pkg.version,
                        details=pkg.resolved,
                    )
                )
        return findings

    def _rule_http_registry(self, lockfile: ParsedLockfile) -> list[Finding]:
        """Flag packages resolved over plain HTTP (MITM risk)."""
        findings = []
        for pkg in lockfile.packages:
            if pkg.resolved.startswith("http://"):
                findings.append(
                    Finding(
                        rule="http-registry",
                        severity="critical",
                        message="resolved over plain HTTP — MITM risk",
                        package=pkg.name,
                        version=pkg.version,
                        details=pkg.resolved,
                    )
                )
        return findings

    def _rule_mixed_registries(self, lockfile: ParsedLockfile) -> list[Finding]:
        """Detect if packages come from multiple different registries."""
        registries: set[str] = set()
        for pkg in lockfile.packages:
            if pkg.registry:
                registries.add(pkg.registry)

        trusted_found = registries & self.trusted_registries
        untrusted_found = registries - self.trusted_registries
        if trusted_found and untrusted_found:
            return [
                Finding(
                    rule="mixed-registries",
                    severity="info",
                    message=f"packages from {len(registries)} different registries",
                    details=f"registries: {', '.join(sorted(registries))}",
                )
            ]
        return []

    def _rule_empty_version(self, lockfile: ParsedLockfile) -> list[Finding]:
        """Flag packages with empty versions (possible manipulation)."""
        findings = []
        for pkg in lockfile.packages:
            if not pkg.version and pkg.name:
                findings.append(
                    Finding(
                        rule="empty-version",
                        severity="warning",
                        message="package has no version pinned",
                        package=pkg.name,
                    )
                )
        return findings
