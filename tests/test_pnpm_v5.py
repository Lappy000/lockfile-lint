"""Regressions for legacy and current pnpm package identifiers."""

import json

import pytest
import yaml

from lockfile_lint.cli import main
from lockfile_lint.scanner import Scanner


@pytest.mark.parametrize(
    ("lockfile_version", "package_name", "package_id"),
    [
        (5.4, "fixture-dep", "/fixture-dep/1.2.3"),
        (5.4, "@fixture/dep", "/@fixture/dep/1.2.3"),
        (6.0, "fixture-dep", "/fixture-dep@1.2.3"),
        (6.0, "@fixture/dep", "/@fixture/dep@1.2.3"),
        # pnpm v6+ appends resolved peers to the identifier. They are not part
        # of the version; leaving them in made every exact-version check miss.
        (6.0, "fixture-dep", "/fixture-dep@1.2.3(react@19.1.0)"),
        (6.0, "fixture-dep", "/fixture-dep@1.2.3(react@19.1.0)(types@5.6.0)"),
        (9.0, "fixture-dep", "/fixture-dep@1.2.3(react@19.1.0)"),
        ("9.0", "fixture-dep", "fixture-dep@1.2.3"),
        ("9.0", "@fixture/dep", "@fixture/dep@1.2.3"),
    ],
)
def test_pnpm_package_identifiers_are_scanned(
    tmp_path, capsys, lockfile_version, package_name, package_id
):
    lockfile = tmp_path / "pnpm-lock.yaml"
    lockfile.write_text(
        yaml.safe_dump(
            {
                "lockfileVersion": lockfile_version,
                "packages": {
                    package_id: {
                        "resolution": {
                            "tarball": "http://registry.example.invalid/package.tgz",
                            "integrity": "sha512-fixture",
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    parsed = Scanner(tmp_path).parse_lockfile(lockfile)
    assert parsed is not None
    assert [(entry.name, entry.version) for entry in parsed.packages] == [(package_name, "1.2.3")]
    assert main([str(tmp_path), "--json", "--rules", "http-registry"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"] == 1
    assert report["errors"] == []
    assert len(report["findings"]) == 1
    assert report["findings"][0]["package"] == package_name
    assert report["findings"][0]["rule"] == "http-registry"


def test_peer_suffix_does_not_hide_a_malicious_version(tmp_path, capsys):
    """Regression: a malicious pin with resolved peers used to scan clean."""
    lockfile = tmp_path / "pnpm-lock.yaml"
    lockfile.write_text(
        yaml.safe_dump(
            {
                "lockfileVersion": "9.0",
                "packages": {
                    "/@tanstack/react-router@1.169.5(react@19.1.0)": {
                        "resolution": {"integrity": "sha512-fixture"}
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    assert main([str(tmp_path), "--json", "--rules", "malicious-package"]) == 2
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert [(f["package"], f["version"]) for f in findings] == [
        ("@tanstack/react-router", "1.169.5")
    ]
