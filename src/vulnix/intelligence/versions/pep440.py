"""PEP 440 ordering for PyPI, delegated to ``packaging.version.Version`` (the reference implementation).

Covers epochs, pre/post/dev releases and local versions. Legacy non-PEP 440 strings raise InvalidVersion.
"""

from __future__ import annotations

from packaging.version import InvalidVersion as _PackagingInvalid
from packaging.version import Version

from vulnix.intelligence.versions.base import InvalidVersion


def pep440_key(version: str) -> Version:
    try:
        return Version(version.strip())
    except _PackagingInvalid as exc:
        raise InvalidVersion(f"not a PEP 440 version: {version!r}") from exc
