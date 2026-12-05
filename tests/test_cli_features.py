"""CLI features: config files, SARIF output, rule catalog, failure modes."""

import json

import pytest

from lockfile_lint.cli import EXIT_CRITICAL, EXIT_OK, EXIT_USAGE, EXIT_WARNING, main
from lockfile_lint.formatter import RULES

MALICIOUS = ("@tanstack/react-router", "1.169.5")


def write_lockfile(tmp_path, *, package=MALICIOUS, missing_integrity=True):
    name, version = package
    entry = {
        "version": version,
        "resolved": f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz",
    }
    if not missing_integrity:
        entry["integrity"] = "sha512-fixture"
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {f"node_modules/{name}": entry}}),
        encoding="utf-8",
    )


class TestListRules:
    def test_lists_every_rule_with_severity(self, capsys):
        assert main(["--list-rules"]) == EXIT_OK
        out = capsys.readouterr().out
        for rule_id, (severity, description) in RULES.items():
            assert rule_id in out
            assert severity in out
            assert description in out

    def test_does_not_require_a_directory(self, tmp_path, capsys):
        # --list-rules must work from anywhere, including a path that is not a directory.
        assert main(["--list-rules", str(tmp_path / "does-not-exist")]) == EXIT_OK


class TestUnknownRule:
    def test_is_an_error_not_an_empty_scan(self, tmp_path, capsys):
        # Regress: an unknown --rules name used to select zero rules and print
        # "no issues found" on a lockfile that contained a malicious package.
        write_lockfile(tmp_path)
        code = main([str(tmp_path), "--rules", "malicious-pakage"])
        captured = capsys.readouterr()
        assert code == EXIT_USAGE
        assert "unknown rule" in captured.err
        assert "malicious-pakage" in captured.err
        assert "no issues found" not in captured.out

    def test_config_file_with_unknown_rule_is_rejected(self, tmp_path, capsys):
        write_lockfile(tmp_path)
        (tmp_path / ".lockfile-lint.json").write_text('{"rules": ["nope"]}', encoding="utf-8")
        assert main([str(tmp_path)]) == EXIT_USAGE
        assert "unknown rule" in capsys.readouterr().err


class TestConfigFile:
    def test_json_config_disables_a_rule(self, tmp_path, capsys):
        write_lockfile(tmp_path)
        (tmp_path / ".lockfile-lint.json").write_text(
            json.dumps({"rules": ["missing-integrity"]}), encoding="utf-8"
        )
        report = json.loads(_run_json(tmp_path, capsys))
        assert {f["rule"] for f in report["findings"]} == {"missing-integrity"}

    def test_ignore_packages(self, tmp_path, capsys):
        write_lockfile(tmp_path, missing_integrity=False)
        (tmp_path / ".lockfile-lint.json").write_text(
            json.dumps({"ignore_packages": [MALICIOUS[0]]}), encoding="utf-8"
        )
        report = json.loads(_run_json(tmp_path, capsys))
        assert report["findings"] == []

    def test_strict_from_config_fails_on_warning(self, tmp_path, capsys):
        write_lockfile(tmp_path, package=("express", "4.18.2"))
        assert main([str(tmp_path), "--json"]) == EXIT_OK
        capsys.readouterr()
        (tmp_path / ".lockfile-lint.json").write_text('{"strict": true}', encoding="utf-8")
        assert main([str(tmp_path), "--json"]) == EXIT_WARNING

    def test_trusted_registries_from_config(self, tmp_path, capsys):
        name, version = "fixture", "1.0.0"
        (tmp_path / "package-lock.json").write_text(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        f"node_modules/{name}": {
                            "version": version,
                            "resolved": "https://nexus.corp.example/fixture/-/fixture-1.0.0.tgz",
                            "integrity": "sha512-fixture",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        args = [str(tmp_path), "--json", "--rules", "untrusted-registry", "mixed-registries"]
        # A warning alone is exit 0 without --strict; the finding is what matters here.
        assert main(args) == EXIT_OK
        assert json.loads(capsys.readouterr().out)["findings"]
        (tmp_path / ".lockfile-lint.json").write_text(
            json.dumps({"trusted_registries": ["nexus.corp.example"]}), encoding="utf-8"
        )
        assert main(args) == EXIT_OK
        assert json.loads(capsys.readouterr().out)["findings"] == []

    def test_pyproject_toml_config(self, tmp_path, capsys):
        write_lockfile(tmp_path)
        (tmp_path / "pyproject.toml").write_text(
            '[tool.lockfile-lint]\nrules = ["malicious-package"]\n', encoding="utf-8"
        )
        report = json.loads(_run_json(tmp_path, capsys))
        assert {f["rule"] for f in report["findings"]} == {"malicious-package"}

    def test_pyproject_without_section_is_ignored(self, tmp_path, capsys):
        write_lockfile(tmp_path)
        (tmp_path / "pyproject.toml").write_text("[project]\nname = 'x'\n", encoding="utf-8")
        report = json.loads(_run_json(tmp_path, capsys))
        assert "missing-integrity" in {f["rule"] for f in report["findings"]}

    @pytest.mark.parametrize(
        "content",
        [
            "{not json",
            '{"rules": "malicious-package"}',
            '{"strict": "yes"}',
            '{"ignore_packages": [1]}',
            '{"unknown_key": 1}',
        ],
    )
    def test_invalid_config_is_an_error_not_a_silent_default(self, tmp_path, capsys, content):
        write_lockfile(tmp_path)
        (tmp_path / ".lockfile-lint.json").write_text(content, encoding="utf-8")
        assert main([str(tmp_path)]) == EXIT_USAGE
        assert capsys.readouterr().err.startswith("error:")

    def test_explicit_config_path(self, tmp_path, capsys):
        write_lockfile(tmp_path)
        config = tmp_path / "custom.json"
        config.write_text('{"rules": ["http-registry"]}', encoding="utf-8")
        report = json.loads(_run_json(tmp_path, capsys, "--config", str(config)))
        assert report["findings"] == []
        assert report["rules"] == ["http-registry"]

    def test_missing_explicit_config_path_is_an_error(self, tmp_path, capsys):
        write_lockfile(tmp_path)
        code = main([str(tmp_path), "--config", str(tmp_path / "nope.json")])
        assert code == EXIT_USAGE
        assert "config file not found" in capsys.readouterr().err

    def test_cli_flag_overrides_config(self, tmp_path, capsys):
        write_lockfile(tmp_path)
        (tmp_path / ".lockfile-lint.json").write_text(
            '{"rules": ["http-registry"]}', encoding="utf-8"
        )
        report = json.loads(_run_json(tmp_path, capsys, "--rules", "malicious-package"))
        assert report["rules"] == ["malicious-package"]


class TestSarifOutput:
    def test_sarif_is_valid_and_carries_the_finding(self, tmp_path, capsys):
        write_lockfile(tmp_path, missing_integrity=False)
        code = main([str(tmp_path), "--format", "sarif"])
        assert code == EXIT_CRITICAL
        report = json.loads(capsys.readouterr().out)

        assert report["version"] == "2.1.0"
        assert report["$schema"].endswith("sarif-schema-2.1.0.json")
        driver = report["runs"][0]["tool"]["driver"]
        assert driver["name"] == "lockfile-lint"
        assert driver["informationUri"] == "https://github.com/Lappy000/lockfile-lint"

        # Every rule is declared so GitHub shows which checks ran.
        assert [r["id"] for r in driver["rules"]] == list(RULES)

        (result,) = report["runs"][0]["results"]
        assert result["ruleId"] == "malicious-package"
        assert result["level"] == "error"
        assert result["ruleIndex"] == list(RULES).index("malicious-package")
        assert result["properties"] == {"package": MALICIOUS[0], "version": MALICIOUS[1]}
        assert "GHSA-g7cv-rxg3-hmpx" in result["message"]["text"]

        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        # Relative to the scanned project, as Code Scanning requires; never absolute.
        assert uri == "package-lock.json"

        props = report["runs"][0]["properties"]
        assert props["rules"] == list(RULES)
        assert len(props["maliciousDatabaseVersion"]) == 10

    def test_sarif_with_no_findings(self, tmp_path, capsys):
        write_lockfile(tmp_path, package=("express", "4.18.2"), missing_integrity=False)
        assert main([str(tmp_path), "--format", "sarif"]) == EXIT_OK
        assert json.loads(capsys.readouterr().out)["runs"][0]["results"] == []

    def test_json_and_format_are_mutually_exclusive(self, tmp_path, capsys):
        write_lockfile(tmp_path)
        with pytest.raises(SystemExit) as excinfo:
            main([str(tmp_path), "--json", "--format", "sarif"])
        assert excinfo.value.code == 2
        assert "not allowed with" in capsys.readouterr().err


class TestTextOutput:
    def test_clean_scan(self, tmp_path, capsys):
        write_lockfile(tmp_path, package=("express", "4.18.2"), missing_integrity=False)
        assert main([str(tmp_path)]) == EXIT_OK
        assert "no issues found" in capsys.readouterr().out

    def test_critical_shows_advisory_reference(self, tmp_path, capsys):
        write_lockfile(tmp_path, missing_integrity=False)
        assert main([str(tmp_path)]) == EXIT_CRITICAL
        out = capsys.readouterr().out
        assert "GHSA-g7cv-rxg3-hmpx" in out
        assert f"{MALICIOUS[0]}@{MALICIOUS[1]}" in out

    def test_nonexistent_directory_is_a_usage_error(self, tmp_path, capsys):
        assert main([str(tmp_path / "nope")])


def _run_json(tmp_path, capsys, *extra):
    code = main([str(tmp_path), "--json", *extra])
    captured = capsys.readouterr()
    assert captured.err == ""
    assert code in (EXIT_OK, EXIT_WARNING, EXIT_CRITICAL)
    return captured.out
