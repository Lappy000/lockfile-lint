"""Regenerate ``src/lockfile_lint/malicious_db.py`` from primary advisory sources.

Usage::

    python scripts/update_malicious_db.py            # writes the module
    python scripts/update_malicious_db.py --check    # exit 1 if the module is stale

Sources (both fetched live, nothing is hand-typed):

* GitHub Advisory Database via ``gh api`` for GHSA-g7cv-rxg3-hmpx.
* NVD 2.0 API for CVE-2026-45321 (``vulnStatus: Analyzed``). NVD is the fuller
  record: it also lists the second-wave packages that have no separate GHSA.

Only exact ``name@version`` pairs are emitted. Range-based advisories are skipped
on purpose: a lockfile pins one concrete version, and a range would flag clean
releases too.
"""

from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import subprocess
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

CVE = "CVE-2026-45321"
PRIMARY_GHSA = "GHSA-g7cv-rxg3-hmpx"
NVD_URL = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE}"
ADVISORY_API = "/advisories"

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT = REPO_ROOT / "src" / "lockfile_lint" / "malicious_db.py"

# Commonly typosquatted package names. A curated denylist, not advisory data:
# every version of these is malicious regardless of version.
TYPOSQUATS = [
    "crossenv",
    "cross-env.js",
    "d3.js",
    "fabric-js",
    "ffmepg",
    "gruntcli",
    "http-proxy.js",
    "jquery.js",
    "mariadb",
    "mongose",
    "mssql.js",
    "mssql-node",
    "mysqljs",
    "node-hierarchicalsoftmax",
    "nodecaffe",
    "nodefabric",
    "nodemailer-js",
    "nodesass",
    "nodesqlite",
    "node-tkinter",
    "opencv.js",
    "openssl.js",
    "proxy.js",
    "shadowsock",
    "smb",
    "sqlite.js",
    "sqlserver",
    "tkinter",
]

HEADER = '''"""Curated malicious-package database for lockfile-lint.

GENERATED FILE - do not edit by hand. Run ``python scripts/update_malicious_db.py``.

Every version listed here is taken from a primary source, never guessed:

* ``{primary}`` / ``{cve}`` - GitHub Advisory Database.
* ``{cve}`` (NVD, status ``Analyzed``) - for packages the advisory database
  does not carry as a separate advisory.

Scope: exact ``package@version`` pairs only. Range-based advisories are out of
scope because a lockfile pins one concrete version, and the trade-off made here
is zero false positives over recall.

Database generated on {date}.
"""

from __future__ import annotations

# npm package identifiers, case-sensitive. Scoped names keep their "@scope/".
KNOWN_MALICIOUS: dict[str, set[str]] = {{
'''


def npm_name(nvd_product: str) -> str:
    """Map an NVD CPE product to its npm name.

    NVD writes scoped packages as ``tanstack/router-core`` and unscoped ones as
    ``cross-stitch``; the CPE vendor repeats the scope.
    """
    product = nvd_product.replace("\\", "")
    if "/" in product:
        scope, rest = product.split("/", 1)
        return f"@{scope}/{rest}"
    return product


def fetch_nvd() -> dict:
    """Fetch the NVD record. NVD is slow and rate-limited, so retry with backoff."""
    last_error: Exception | None = None
    for attempt in range(4):
        try:
            request = urllib.request.Request(NVD_URL, headers={"User-Agent": "lockfile-lint"})
            with urllib.request.urlopen(request, timeout=90) as response:
                return json.load(response)
        except (TimeoutError, OSError) as exc:
            last_error = exc
            wait = 5 * (attempt + 1)
            print(f"NVD attempt {attempt + 1} failed ({exc.__class__.__name__}), retry in {wait}s")
            time.sleep(wait)
    raise SystemExit(f"NVD unreachable after retries: {last_error}")


def fetch_ghsa(ghsa_id: str) -> dict:
    out = subprocess.run(
        ["gh", "api", f"{ADVISORY_API}/{ghsa_id}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return json.loads(out.stdout)


def collect() -> tuple[dict[str, set[str]], dict[str, str], list[str]]:
    nvd = fetch_nvd()
    cpe_rows: list[tuple[str, str, str]] = []
    for cfg in nvd["vulnerabilities"][0]["cve"]["configurations"]:
        for node in cfg["nodes"]:
            for match in node["cpeMatch"]:
                parts = match["criteria"].split(":")
                eco = parts[10] if len(parts) > 10 else ""
                cpe_rows.append((parts[4], parts[5], eco))

    excluded = sorted({npm_name(p) for p, _v, eco in cpe_rows if eco != "node.js"})
    npm_versions: dict[str, set[str]] = defaultdict(set)
    for product, version, eco in cpe_rows:
        if eco == "node.js":
            npm_versions[npm_name(product)].add(version)

    reference: dict[str, str] = {name: f"{CVE} (NVD)" for name in npm_versions}

    # The primary advisory is more specific than the CVE, so it wins.
    for vuln in fetch_ghsa(PRIMARY_GHSA)["vulnerabilities"]:
        if vuln["package"]["ecosystem"] != "npm":
            continue
        name = vuln["package"]["name"]
        for version in vuln["vulnerable_version_range"].split(", "):
            version = version.strip().lstrip("= ")
            if version and version[0].isdigit():
                npm_versions[name].add(version)
        reference[name] = PRIMARY_GHSA

    # Clean release that shares a package name must never be flagged by accident.
    for name, versions in npm_versions.items():
        for version in versions:
            parts = version.split(".")
            if len(parts) != 3 or not all(p.isdigit() for p in parts):
                raise SystemExit(f"refusing to emit non-concrete version {name}@{version}")

    return dict(npm_versions), reference, excluded


def render(npm_versions: dict[str, set[str]], reference: dict[str, str], today: str) -> str:
    lines = [HEADER.format(primary=PRIMARY_GHSA, cve=CVE, date=today)]
    for name in sorted(npm_versions, key=str.lower):
        versions = ", ".join(repr(v) for v in sorted(npm_versions[name]))
        lines.append(f"    {name!r}: {{{versions}}},\n")
    lines.append("}\n\n")
    lines.append(
        "# Where each entry comes from (advisory id, or the CVE when the advisory\n"
        "# database has no separate record). Keys mirror KNOWN_MALICIOUS.\n"
        "ADVISORY_REF: dict[str, str] = {\n"
    )
    for name in sorted(npm_versions, key=str.lower):
        lines.append(f"    {name!r}: {reference.get(name, CVE)!r},\n")
    lines.append("}\n\n")
    lines.append(
        "# Commonly typosquatted package names (curated denylist, any version).\n"
        "TYPOSQUAT_PACKAGES: set[str] = {\n"
    )
    for name in TYPOSQUATS:
        lines.append(f"    {name!r},\n")
    lines.append("}\n\n")
    lines.append(f'DB_VERSION = "{today}"\n')
    return ruff_format("".join(lines))


def ruff_format(source: str) -> str:
    """Run the project's Ruff settings over the generated module.

    CI enforces ``ruff format --check`` on ``src/``, so the generator has to
    emit exactly what Ruff wants. Formatting here, instead of leaving it to
    whoever commits, keeps the module reproducible byte for byte.
    """
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(OUTPUT), "-"],
            input=source,
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=REPO_ROOT,
        )
    except OSError:
        return source
    if completed.returncode != 0:
        raise SystemExit(f"ruff format failed on the generated module:\n{completed.stderr}")
    return completed.stdout


def committed_data() -> tuple[dict[str, set[str]], dict[str, str]]:
    """Import the committed module and return its two mappings."""
    spec = importlib.util.spec_from_file_location("lockfile_lint_malicious_db_committed", OUTPUT)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot import {OUTPUT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return (
        {k: set(v) for k, v in module.KNOWN_MALICIOUS.items()},
        dict(module.ADVISORY_REF),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 if the committed database differs from the live sources",
    )
    parser.add_argument(
        "--date",
        default=None,
        help="stamp to record as the database version (default: today, ISO date)",
    )
    args = parser.parse_args()

    npm_versions, reference, excluded = collect()
    counts = Counter(len(v) for v in npm_versions.values())
    print(
        f"{CVE}: {len(npm_versions)} npm packages, {sum(map(len, npm_versions.values()))} versions"
    )
    print(f"versions per package: {dict(sorted(counts.items()))}")
    print(f"excluded non-npm packages: {excluded}")

    # The CVE description states 84 versions across 42 @tanstack packages; the
    # primary advisory must still say so or the data model has changed.
    tanstack = [n for n in npm_versions if n.startswith("@tanstack/")]
    if len(tanstack) != 42 or sum(len(npm_versions[n]) for n in tanstack) != 84:
        raise SystemExit(
            f"@tanstack shape changed: {len(tanstack)} packages, "
            f"{sum(len(npm_versions[n]) for n in tanstack)} versions (expected 42 / 84)"
        )

    if args.check:
        # Compare data, not text: the committed module is Ruff-formatted and
        # carries the day it was generated, neither of which is a data change.
        on_disk_versions, on_disk_reference = committed_data()
        if on_disk_versions != npm_versions or on_disk_reference != reference:
            print(f"STALE: {OUTPUT} differs from the current advisory data")
            return 1
        print("up to date")
        return 0

    today = args.date or datetime.date.today().isoformat()
    OUTPUT.write_text(render(npm_versions, reference, today), encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
