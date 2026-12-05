"""Machine-readable report formats."""

from __future__ import annotations

from pathlib import Path

from lockfile_lint import __version__

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

# Rule id -> (default severity, one-line description).
# This is the single source of truth for the rule catalog; RuleEngine builds its
# own rule list from it, so a rule cannot exist in one place and not the other.
RULES: dict[str, tuple[str, str]] = {
    "malicious-package": (
        "critical",
        "A pinned package version is listed as malicious in the advisory database.",
    ),
    "untrusted-registry": (
        "warning",
        "A package is resolved from a registry that is not in the trusted list.",
    ),
    "missing-integrity": (
        "warning",
        "A package is pinned without an integrity (SRI) hash.",
    ),
    "suspicious-url": (
        "critical",
        "A package is resolved from a tunnel, loopback or file:// URL.",
    ),
    "git-dependency": (
        "warning",
        "A package is resolved from a git reference, which is vulnerable to repo transfer attacks.",
    ),
    "http-registry": (
        "critical",
        "A package is resolved over plain HTTP and can be replaced in transit.",
    ),
    "mixed-registries": (
        "info",
        "Packages are resolved from both trusted and untrusted registries.",
    ),
    "empty-version": (
        "warning",
        "A package is pinned without a version.",
    ),
}

RULE_IDS = list(RULES)


def rule_default_severity(rule_id: str) -> str:
    return RULES[rule_id][0]


def _sarif_level(severity: str) -> str:
    return {"critical": "error", "warning": "warning"}.get(severity, "note")


def format_sarif(findings: list[dict], *, version: str = __version__) -> dict:
    """Format findings as SARIF v2.1.0 for GitHub Code Scanning.

    Every rule is declared, not only the ones that fired, so the uploaded report
    shows which checks ran. A finding may carry a ``lockfile`` key naming the
    artifact it came from; it is attached as the result location.
    """
    rules = [
        {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": rule_id.replace("-", " ").title()},
            "fullDescription": {"text": RULES[rule_id][1]},
            "defaultConfiguration": {"level": _sarif_level(RULES[rule_id][0])},
            "properties": {"tags": ["security"]},
        }
        for rule_id in RULE_IDS
    ]

    results = []
    for f in findings:
        message = f["message"]
        if f.get("details"):
            message = f"{message} — {f['details']}"
        result: dict = {
            "ruleId": f["rule"],
            "ruleIndex": RULE_IDS.index(f["rule"]),
            "level": _sarif_level(f["severity"]),
            "message": {"text": message},
        }
        properties: dict = {}
        if f.get("package"):
            properties["package"] = f["package"]
        if f.get("version"):
            properties["version"] = f["version"]
        if properties:
            result["properties"] = properties
        if f.get("lockfile"):
            # Code Scanning drops results whose artifact URI is not inside the
            # repository root, so the path is made relative to the scanned
            # project. Absolute paths are only kept when that is impossible.
            path = Path(f["lockfile"])
            base = Path(f["project_root"]) if f.get("project_root") else None
            try:
                uri = path.relative_to(base).as_posix() if base else path.as_posix()
            except ValueError:
                uri = path.as_posix()
            result["locations"] = [
                {
                    "physicalLocation": {"artifactLocation": {"uri": uri}},
                    "message": {"text": f["message"]},
                }
            ]
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lockfile-lint",
                        "version": version,
                        "informationUri": "https://github.com/Lappy000/lockfile-lint",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
