"""Version management."""

from lockfile_lint.malicious_db import DB_VERSION

__version__ = "0.2.0"


def get_version_info() -> dict:
    """Return version metadata."""
    return {
        "version": __version__,
        "python_minimum": "3.9",
        "malicious_db_version": DB_VERSION,
    }
