"""Inventory models: technologies and dependencies discovered in a target."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field

from vulnix.models.finding import Confidence


class Ecosystem(StrEnum):
    """Names follow the OSV ecosystem vocabulary so they can be sent to OSV unchanged."""

    NPM = "npm"
    PYPI = "PyPI"
    PACKAGIST = "Packagist"
    MAVEN = "Maven"
    GO = "Go"
    CRATES = "crates.io"
    RUBYGEMS = "RubyGems"
    NUGET = "NuGet"


class TechEvidence(BaseModel):
    source: str  # "manifest" | "lockfile" | "config" | "code" | "http"
    detail: str
    file: str | None = None


class Technology(BaseModel):
    name: str  # canonical, e.g. "Next.js", "Django", "NGINX"
    category: str  # "frontend" | "backend" | "infrastructure" | "language" | "server"
    version: str | None = None  # None unless actually evidenced
    version_source: str | None = None  # where the version came from
    confidence: Confidence = Confidence.MEDIUM
    evidence: list[TechEvidence] = Field(default_factory=list)
    root: str | None = None  # directory (relative to scan root) the technology was found in


class Dependency(BaseModel):
    name: str
    ecosystem: Ecosystem
    version: str | None = None  # exact resolved/locked version, None when only a constraint is known
    constraint: str | None = None  # declared range, e.g. "^4.17.0", ">=2.0,<3"
    direct: bool | None = None  # None = unknown
    dev: bool = False
    source_file: str  # path relative to scan root
    line: int | None = None
    locked: bool = False  # True when version came from a lockfile (resolved), not a declaration
    parents: list[str] = Field(default_factory=list)  # "name@version" of packages that require this one
    registry: str | None = None  # resolved URL / registry when the lockfile states it
    integrity: str | None = None

    @property
    def coordinate(self) -> str:
        return f"{self.ecosystem.value}:{self.name}@{self.version or self.constraint or '?'}"
