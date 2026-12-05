"""The malicious-package database must agree with its published sources.

These tests pin the *shape* and the *provenance* of the data, plus a handful of
exact vectors taken straight from the advisories, so a future regeneration that
drops or invents entries fails loudly instead of silently shipping bad data.
"""

import json

import pytest

from lockfile_lint.malicious_db import (
    ADVISORY_REF,
    DB_VERSION,
    KNOWN_MALICIOUS,
    TYPOSQUAT_PACKAGES,
)
from lockfile_lint.rules import RuleEngine
from lockfile_lint.scanner import PackageEntry, ParsedLockfile


def run_engine(packages: list[PackageEntry]) -> list[dict]:
    lockfile = ParsedLockfile(path=None, format="npm", packages=packages)
    return RuleEngine(enabled_rules=["malicious-package"]).run(lockfile)


def pkg(name: str, version: str) -> PackageEntry:
    return PackageEntry(name=name, version=version)


class TestDatabaseIntegrity:
    def test_every_entry_has_a_reference(self):
        assert set(ADVISORY_REF) == set(KNOWN_MALICIOUS)

    def test_no_wildcards_in_version_pinned_database(self):
        # A lockfile pins an exact version, so "*" would flag clean releases too.
        assert all("*" not in versions for versions in KNOWN_MALICIOUS.values())

    def test_no_empty_version_sets(self):
        assert all(versions for versions in KNOWN_MALICIOUS.values())

    def test_every_version_is_a_concrete_semver(self):
        for name, versions in KNOWN_MALICIOUS.items():
            for version in versions:
                parts = version.split(".")
                assert len(parts) == 3, f"{name}@{version}"
                assert all(p.isdigit() for p in parts), f"{name}@{version}"

    def test_typosquats_do_not_overlap_pinned_entries(self):
        assert not (TYPOSQUAT_PACKAGES & set(KNOWN_MALICIOUS))

    def test_db_version_is_an_iso_date(self):
        assert len(DB_VERSION) == 10 and DB_VERSION[4] == "-" and DB_VERSION[7] == "-"


class TestTanstackAdvisory:
    """GHSA-g7cv-rxg3-hmpx: 84 malicious versions across 42 @tanstack/* packages."""

    TANSTACK = {k: v for k, v in KNOWN_MALICIOUS.items() if k.startswith("@tanstack/")}

    def test_exactly_42_packages_with_two_versions_each(self):
        assert len(self.TANSTACK) == 42
        assert all(len(v) == 2 for v in self.TANSTACK.values())
        assert sum(len(v) for v in self.TANSTACK.values()) == 84

    def test_each_entry_points_at_the_advisory(self):
        assert {ADVISORY_REF[k] for k in self.TANSTACK} == {"GHSA-g7cv-rxg3-hmpx"}

    @pytest.mark.parametrize(
        ("name", "version"),
        [
            ("@tanstack/react-router", "1.169.5"),
            ("@tanstack/react-router", "1.169.8"),
            ("@tanstack/router-core", "1.169.5"),
            ("@tanstack/vue-router", "1.169.8"),
            ("@tanstack/solid-start", "1.167.65"),
            ("@tanstack/zod-adapter", "1.166.15"),
        ],
    )
    def test_flagged(self, name, version):
        findings = run_engine([pkg(name, version)])
        assert len(findings) == 1
        assert findings[0]["rule"] == "malicious-package"
        assert findings[0]["severity"] == "critical"

    @pytest.mark.parametrize(
        ("name", "version"),
        [
            ("@tanstack/react-router", "1.169.9"),  # first patched release
            ("@tanstack/react-router", "1.169.4"),  # older, never malicious
            ("@tanstack/react-router", "1.120.2"),  # pre-compromise release
            ("@tanstack/router-core", "1.169.9"),
        ],
    )
    def test_clean_versions_of_affected_packages_are_not_flagged(self, name, version):
        assert run_engine([pkg(name, version)]) == []


class TestSecondWave:
    """Packages NVD lists under CVE-2026-45321 that have no separate GHSA."""

    @pytest.mark.parametrize(
        ("name", "version"),
        [
            ("@uipath/robot", "1.3.4"),
            ("@uipath/cli", "1.0.1"),
            ("@mesadev/sdk", "0.28.3"),
            ("opensearch", "3.6.2"),
            ("@squawk/airports", "0.6.5"),
            ("@tallyui/core", "0.2.2"),
        ],
    )
    def test_flagged(self, name, version):
        assert len(run_engine([pkg(name, version)])) == 1

    def test_uipath_robot_has_single_listed_version(self):
        assert KNOWN_MALICIOUS["@uipath/robot"] == {"1.3.4"}
        # A different release of the same package is not flagged.
        assert run_engine([pkg("@uipath/robot", "1.3.5")]) == []

    def test_python_only_packages_are_not_in_the_npm_database(self):
        assert "mistralai" not in KNOWN_MALICIOUS
        assert "guardrails_ai" not in KNOWN_MALICIOUS

    def test_nvd_only_entries_say_so(self):
        assert ADVISORY_REF["@uipath/robot"] == "CVE-2026-45321 (NVD)"


class TestTyposquats:
    def test_any_version_is_flagged(self):
        assert len(run_engine([pkg("crossenv", "1.0.0")])) == 1
        assert len(run_engine([pkg("crossenv", "9.9.9")])) == 1

    def test_real_package_with_similar_name_is_not_flagged(self):
        assert run_engine([pkg("cross-env", "7.0.3")]) == []


class TestDatabaseIsSerializable:
    def test_json_round_trip(self):
        blob = json.dumps({k: sorted(v) for k, v in KNOWN_MALICIOUS.items()})
        assert len(json.loads(blob)) == len(KNOWN_MALICIOUS)
