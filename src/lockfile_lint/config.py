"""Configuration file support for lockfile-lint."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

CONFIG_FILENAMES = (".lockfile-lint.json", ".lockfile-lintrc")


class ConfigError(ValueError):
    """Raised when a config file exists but cannot be used."""


@dataclass
class LintConfig:
    """Configuration loaded from ``.lockfile-lint.json`` or ``pyproject.toml``."""

    rules: list[str] | None = None
    ignore_packages: set[str] = field(default_factory=set)
    strict: bool = False
    trusted_registries: set[str] = field(default_factory=set)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LintConfig":
        """Build a config from a plain mapping, validating every known key."""
        if not isinstance(data, dict):
            raise ConfigError("config must be a JSON object")
        unknown = set(data) - {f.name for f in fields(cls)}
        if unknown:
            raise ConfigError(f"unknown config key(s): {', '.join(sorted(unknown))}")

        rules = data.get("rules")
        if rules is not None:
            if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
                raise ConfigError("'rules' must be a list of rule names")
        ignore_packages = data.get("ignore_packages", [])
        if not isinstance(ignore_packages, list) or not all(
            isinstance(p, str) for p in ignore_packages
        ):
            raise ConfigError("'ignore_packages' must be a list of package names")
        trusted_registries = data.get("trusted_registries", [])
        if not isinstance(trusted_registries, list) or not all(
            isinstance(r, str) for r in trusted_registries
        ):
            raise ConfigError("'trusted_registries' must be a list of hostnames")
        strict = data.get("strict", False)
        if not isinstance(strict, bool):
            raise ConfigError("'strict' must be true or false")

        return cls(
            rules=rules,
            ignore_packages=set(ignore_packages),
            strict=strict,
            trusted_registries=set(trusted_registries),
        )

    @classmethod
    def from_file(cls, path: Path) -> "LintConfig":
        """Load config from a JSON file."""
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot read config file {path}: {exc}") from exc
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"{path} is not valid JSON: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def discover(cls, project_path: Path) -> "LintConfig | None":
        """Auto-discover config file in project."""
        for name in CONFIG_FILENAMES:
            candidate = project_path / name
            if candidate.is_file():
                return cls.from_file(candidate)
        # Try pyproject.toml
        pyproject = project_path / "pyproject.toml"
        if pyproject.is_file():
            return cls._from_pyproject(pyproject)
        return None

    @classmethod
    def _from_pyproject(cls, path: Path) -> "LintConfig | None":
        """Extract config from ``[tool.lockfile-lint]`` in ``pyproject.toml``."""
        try:
            import tomllib
        except ImportError:  # Python < 3.11
            try:
                import tomli as tomllib  # type: ignore[no-redef]
            except ImportError:
                return None
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return None
        section = data.get("tool", {}).get("lockfile-lint")
        if not section:
            return None
        return cls.from_dict(section)
