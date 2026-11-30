"""Resolution of ``include`` / ``Include`` patterns strictly inside the scan root.

A pattern is resolved relative to the directory of the main configuration file. Absolute patterns
(``/etc/nginx/conf.d/*.conf``) cannot be read as written - that would leave the scan root - so their
trailing path components (``nginx/conf.d/*.conf``, ``conf.d/*.conf``; a file name alone only when it has no
wildcard) are matched under the configuration directory instead. Nothing outside the
scan root is ever opened; symlinks are not followed.
"""

from __future__ import annotations

import glob
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

MAX_INCLUDE_FILES = 500


@dataclass
class IncludeResult:
    files: list[tuple[str, str]] = field(default_factory=list)  # (path relative to scan root, text)
    note: str | None = None  # why nothing (or not everything) was included


# (pattern as written, file containing the include) -> result
IncludeLoader = Callable[[str, str], IncludeResult]


class FsIncludeLoader:
    """Include loader bound to a scan root and the directory of the main configuration file."""

    def __init__(self, root: Path, config_dir: Path, read: Callable[[Path], str | None],
                 excluded: Callable[[str], bool] | None = None) -> None:
        self.root = root.resolve()
        self.config_dir = config_dir.resolve()
        self.read = read
        self.excluded = excluded or (lambda _rel: False)
        self.loaded: set[str] = set()  # every relative path handed to a parser

    @staticmethod
    def _absolute(pattern: str) -> bool:
        """Server configuration uses POSIX paths whatever system the scan runs on ('/etc/nginx/...' on Windows too)."""
        return pattern.startswith("/") or os.path.isabs(pattern)

    def _inside(self, path: str) -> bool:
        return os.path.commonpath([str(self.root), path]) == str(self.root)

    def _candidates(self, pattern: str) -> tuple[list[str], bool]:
        """Glob patterns to try (normalised, inside the root) and whether any was refused as outside."""
        refused = False
        out: list[str] = []
        if self._absolute(pattern):
            parts = [p for p in pattern.split("/") if p]
            options = ["/".join(parts[i:]) for i in range(1, len(parts))]
            # A bare wildcard file name ('*.conf') would pull in every file of the configuration
            # directory, including the main file itself; only a literal file name is tried alone.
            options = [o for o in options if "/" in o or not glob.has_magic(o)]
            refused = True  # the absolute path itself is never read
        else:
            options = [pattern]
        for option in options:
            full = os.path.normpath(os.path.join(str(self.config_dir), option))
            if self._inside(full):
                out.append(full)
            else:
                refused = True
        return out, refused

    def __call__(self, pattern: str, current_file: str) -> IncludeResult:
        candidates, refused = self._candidates(pattern)
        result = IncludeResult()
        for candidate in candidates:
            matches = sorted(glob.glob(candidate))
            files = [m for m in matches if os.path.isfile(m) and not os.path.islink(m)]
            if not files:
                continue
            for match in files[:MAX_INCLUDE_FILES]:
                real = os.path.realpath(match)
                if not self._inside(real):
                    refused = True
                    continue
                rel = Path(real).relative_to(self.root).as_posix()
                if self.excluded(rel):
                    continue
                text = self.read(Path(real))
                if text is None:
                    continue
                self.loaded.add(rel)
                result.files.append((rel, text))
            break
        if not result.files:
            if refused and not candidates:
                result.note = f"{current_file}: include '{pattern}' points outside the scan root and was not read"
            elif self._absolute(pattern):
                result.note = (f"{current_file}: include '{pattern}' is an absolute path outside the scan root; "
                               "no matching file was found under the configuration directory")
            else:
                result.note = f"{current_file}: include '{pattern}' matched no readable file in the scan root"
        return result
