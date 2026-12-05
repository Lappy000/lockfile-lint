"""SARIF artifact URIs must resolve against the repository root.

Code Scanning drops a result whose artifact it cannot place inside the
repository. The scanned project is usually the repository, but not when the
scan targets a subdirectory of a checkout (CI scanning ``examples/``, a package
inside a monorepo), so the URI is computed from the VCS root when one exists.
"""

import json
import subprocess
import sys
from pathlib import Path


from lockfile_lint.cli import EXIT_CRITICAL, main
from lockfile_lint.formatter import repository_root
from tests.test_cli_features import write_lockfile


def sarif_uri(capsys, *args) -> str:
    assert main([*args, "--format", "sarif"]) == EXIT_CRITICAL
    report = json.loads(capsys.readouterr().out)
    location = report["runs"][0]["results"][0]["locations"][0]
    return location["physicalLocation"]["artifactLocation"]["uri"]


def test_project_is_the_repository_root(tmp_path, monkeypatch, capsys):
    # pytest's tmp_path lives outside any repository; a .git marker makes it one.
    (tmp_path / ".git").mkdir()
    write_lockfile(tmp_path, missing_integrity=False)
    monkeypatch.chdir(tmp_path)
    assert sarif_uri(capsys, ".") == "package-lock.json"


def test_subdirectory_of_a_repository(tmp_path, monkeypatch, capsys):
    (tmp_path / ".git").mkdir()
    project = tmp_path / "examples" / "compromised"
    project.mkdir(parents=True)
    write_lockfile(project, missing_integrity=False)
    monkeypatch.chdir(tmp_path)
    assert sarif_uri(capsys, "examples/compromised") == "examples/compromised/package-lock.json"


def test_subdirectory_given_as_absolute_path(tmp_path, capsys):
    (tmp_path / ".git").mkdir()
    project = tmp_path / "packages" / "web"
    project.mkdir(parents=True)
    write_lockfile(project, missing_integrity=False)
    assert sarif_uri(capsys, str(project)) == "packages/web/package-lock.json"


def test_cwd_inside_the_project_does_not_change_the_uri(tmp_path, monkeypatch, capsys):
    (tmp_path / ".git").mkdir()
    project = tmp_path / "a" / "b"
    project.mkdir(parents=True)
    write_lockfile(project, missing_integrity=False)
    monkeypatch.chdir(project)
    assert sarif_uri(capsys, ".") == "a/b/package-lock.json"


def test_outside_any_repository_falls_back_to_the_project(tmp_path, capsys):
    assert repository_root(tmp_path) is None
    write_lockfile(tmp_path, missing_integrity=False)
    assert sarif_uri(capsys, str(tmp_path)) == "package-lock.json"


def test_project_outside_the_repository_that_is_the_cwd(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.chdir(repo)
    outside = tmp_path / "elsewhere" / "app"
    outside.mkdir(parents=True)
    write_lockfile(outside, missing_integrity=False)
    assert sarif_uri(capsys, str(outside)) == "package-lock.json"


def test_repository_root_finds_the_nearest_ancestor(tmp_path):
    (tmp_path / ".git").mkdir()
    nested = tmp_path / "a" / ".b" / "c"
    nested.mkdir(parents=True)
    (nested / ".git").mkdir()
    assert repository_root(nested / "deep" / "file.json") == nested


def test_repository_root_accepts_a_git_file_for_worktrees(tmp_path):
    (tmp_path / ".git").write_text("gitdir: /elsewhere", encoding="utf-8")
    assert repository_root(tmp_path / "sub") == tmp_path


def test_uri_never_leaks_an_absolute_path(tmp_path, capsys):
    write_lockfile(tmp_path, missing_integrity=False)
    uri = sarif_uri(capsys, str(tmp_path))
    assert not Path(uri).is_absolute()
    assert "\\" not in uri


def test_end_to_end_through_the_entry_point(tmp_path):
    """Same guarantee through ``python -m``, i.e. what CI actually runs."""
    (tmp_path / ".git").mkdir()
    project = tmp_path / "examples" / "x"
    project.mkdir(parents=True)
    write_lockfile(project, missing_integrity=False)
    completed = subprocess.run(
        [sys.executable, "-m", "lockfile_lint", "examples/x", "--format", "sarif"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"), "SYSTEMROOT": ""},
    )
    assert completed.returncode == EXIT_CRITICAL, completed.stderr
    report = json.loads(completed.stdout)
    uri = report["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert uri == "examples/x/package-lock.json"
