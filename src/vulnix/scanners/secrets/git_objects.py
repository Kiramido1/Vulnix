"""Minimal read-only Git object database reader (stdlib only, never runs git).

Supports SHA-1 repositories: loose objects, pack index v2 with non-delta, OFS_DELTA and
REF_DELTA entries, loose refs and packed-refs. Not supported (reported through ``notes``):
SHA-256 repositories, pack index v1, multi-pack-index-only lookups, alternates, reftable refs,
``.git`` files pointing to another directory. Every size is bounded by ``max_object_bytes``.
"""

from __future__ import annotations

import re
import struct
import zlib
from pathlib import Path
from typing import BinaryIO, Self

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_TYPES = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}
_OFS_DELTA, _REF_DELTA = 6, 7
MAX_DELTA_DEPTH = 64
MAX_IDX_BYTES = 128 * 1024 * 1024
MAX_REFS = 2000


class GitFormatError(ValueError):
    """Malformed or unsupported object data (message never includes object content)."""


def apply_delta(base: bytes, delta: bytes, max_size: int) -> bytes:
    """Apply a Git pack delta (copy/insert instructions) to ``base``."""
    pos = 0

    def varint() -> int:
        nonlocal pos
        value = shift = 0
        while True:
            if pos >= len(delta):
                raise GitFormatError("truncated delta header")
            byte = delta[pos]
            pos += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return value

    if varint() != len(base):
        raise GitFormatError("delta base size mismatch")
    target_size = varint()
    if target_size > max_size:
        raise GitFormatError("delta result exceeds size limit")
    out = bytearray()
    while pos < len(delta):
        cmd = delta[pos]
        pos += 1
        if cmd & 0x80:
            offset = size = 0
            for bit in range(4):
                if cmd & (1 << bit):
                    offset |= delta[pos] << (8 * bit)
                    pos += 1
            for bit in range(3):
                if cmd & (0x10 << bit):
                    size |= delta[pos] << (8 * bit)
                    pos += 1
            size = size or 0x10000
            if offset + size > len(base):
                raise GitFormatError("delta copy out of range")
            out += base[offset : offset + size]
        elif cmd:
            if pos + cmd > len(delta):
                raise GitFormatError("delta insert out of range")
            out += delta[pos : pos + cmd]
            pos += cmd
        else:
            raise GitFormatError("reserved delta opcode")
        if len(out) > target_size:
            raise GitFormatError("delta result larger than declared")
    if len(out) != target_size:
        raise GitFormatError("delta result size mismatch")
    return bytes(out)


class _Pack:
    """One ``pack-*.idx`` (v2) with its ``.pack`` file."""

    def __init__(self, idx_path: Path) -> None:
        self.pack_path = idx_path.with_suffix(".pack")
        if idx_path.stat().st_size > MAX_IDX_BYTES:
            raise GitFormatError("pack index too large")
        idx = idx_path.read_bytes()
        if idx[:8] != b"\xfftOc\x00\x00\x00\x02" or len(idx) < 8 + 1024:
            raise GitFormatError("unsupported pack index version")
        self.fanout = struct.unpack(">256I", idx[8 : 8 + 1024])
        self.count = self.fanout[255]
        self._sha_at = 8 + 1024
        self._ofs_at = self._sha_at + 24 * self.count
        self._big_at = self._ofs_at + 4 * self.count
        if len(idx) < self._big_at + 40:
            raise GitFormatError("truncated pack index")
        self.idx = idx
        self.handle: BinaryIO | None = None

    def find(self, sha: bytes) -> int | None:
        lo = self.fanout[sha[0] - 1] if sha[0] else 0
        hi = self.fanout[sha[0]]
        while lo < hi:
            mid = (lo + hi) // 2
            at = self._sha_at + 20 * mid
            current = self.idx[at : at + 20]
            if current == sha:
                (offset,) = struct.unpack_from(">I", self.idx, self._ofs_at + 4 * mid)
                if offset & 0x80000000:
                    (offset,) = struct.unpack_from(">Q", self.idx, self._big_at + 8 * (offset & 0x7FFFFFFF))
                return offset
            if current < sha:
                lo = mid + 1
            else:
                hi = mid
        return None

    def file(self) -> BinaryIO:
        if self.handle is None:
            self.handle = self.pack_path.open("rb")
        return self.handle


def _inflate(handle: BinaryIO, pos: int, size: int) -> bytes:
    handle.seek(pos)
    inflater = zlib.decompressobj()
    out = bytearray()
    while not inflater.eof and len(out) <= size:
        chunk = handle.read(65536)
        if not chunk:
            break
        out += inflater.decompress(chunk, size + 1 - len(out))
        if inflater.unconsumed_tail and len(out) > size:
            break
    if len(out) != size:
        raise GitFormatError("packed object size mismatch")
    return bytes(out)


class GitRepo:
    """Object and ref access for one ``.git`` directory. Use as a context manager."""

    def __init__(self, git_dir: Path, max_object_bytes: int) -> None:
        self.git_dir = git_dir
        self.max_bytes = max_object_bytes
        self.notes: list[str] = []
        self.unreadable = 0  # objects that were missing, oversized, malformed or in an unsupported pack
        self._packs: list[_Pack] | None = None
        self.supported = True
        try:
            config = (git_dir / "config").read_text(encoding="utf-8", errors="replace")
        except OSError:
            config = ""
        if re.search(r"(?im)^\s*objectformat\s*=\s*sha256", config):
            self.supported = False
            self.notes.append("secrets: Git history not scanned (SHA-256 object format is not supported).")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        for pack in self._packs or []:
            if pack.handle is not None:
                pack.handle.close()
                pack.handle = None

    # -- refs ---------------------------------------------------------------------------------
    def _packed_refs(self) -> dict[str, str]:
        refs: dict[str, str] = {}
        try:
            text = (self.git_dir / "packed-refs").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return refs
        for line in text.splitlines():
            sha, _, name = line.partition(" ")
            if _SHA_RE.match(sha) and name.startswith("refs/") and len(refs) < MAX_REFS:
                refs[name.strip()] = sha
        return refs

    def refs(self) -> dict[str, str]:
        """Ref name -> object id for packed-refs and loose refs under refs/ (loose wins)."""
        refs = self._packed_refs()
        base = self.git_dir / "refs"
        try:
            loose = sorted(p for p in base.rglob("*") if p.is_file() and not p.is_symlink())[:MAX_REFS]
        except OSError:
            loose = []
        for path in loose:
            try:
                sha = path.read_text(encoding="ascii", errors="replace").strip()
            except OSError:
                continue
            if _SHA_RE.match(sha):
                refs["refs/" + path.relative_to(base).as_posix()] = sha
        return refs

    def head(self) -> str | None:
        """Object id HEAD resolves to (None for an unborn branch or unreadable HEAD)."""
        try:
            content = (self.git_dir / "HEAD").read_text(encoding="ascii", errors="replace").strip()
        except OSError:
            return None
        if _SHA_RE.match(content):
            return content
        if content.startswith("ref: "):
            return self.refs().get(content[5:].strip())
        return None

    # -- objects ------------------------------------------------------------------------------
    def read(self, sha: str) -> tuple[str, bytes] | None:
        """(type, content) of an object, or None when it cannot be read within the limits."""
        if not self.supported or not _SHA_RE.match(sha):
            return None
        try:
            obj = self._read_loose(sha) or self._read_packed(bytes.fromhex(sha), 0)
        except (GitFormatError, zlib.error, OSError, struct.error, IndexError):
            obj = None
        if obj is None:
            self.unreadable += 1
        return obj

    def _read_loose(self, sha: str) -> tuple[str, bytes] | None:
        path = self.git_dir / "objects" / sha[:2] / sha[2:]
        if not path.is_file():
            return None
        if path.stat().st_size > self.max_bytes + 4096:  # zlib never expands past this for our limit
            raise GitFormatError("loose object too large")
        raw = zlib.decompressobj().decompress(path.read_bytes(), self.max_bytes + 64)
        header, sep, body = raw.partition(b"\x00")
        kind, _, size = header.partition(b" ")
        if not sep or kind.decode("ascii", "replace") not in _TYPES.values() or not size.isdigit():
            raise GitFormatError("malformed loose object header")
        if int(size) > self.max_bytes or int(size) != len(body):
            raise GitFormatError("loose object exceeds size limit")
        return kind.decode("ascii"), body

    def _load_packs(self) -> list[_Pack]:
        if self._packs is None:
            self._packs = []
            skipped = 0
            pack_dir = self.git_dir / "objects" / "pack"
            for idx_path in sorted(pack_dir.glob("*.idx")) if pack_dir.is_dir() else []:
                try:
                    self._packs.append(_Pack(idx_path))
                except (GitFormatError, OSError, struct.error):
                    skipped += 1
            if skipped:
                self.notes.append(
                    f"secrets: {skipped} Git pack index file(s) are in an unsupported format; "
                    "history stored only in those packs was not scanned."
                )
        return self._packs

    def _read_packed(self, sha: bytes, depth: int) -> tuple[str, bytes] | None:
        for pack in self._load_packs():
            offset = pack.find(sha)
            if offset is not None:
                return self._read_at(pack, offset, depth)
        return None

    def _read_at(self, pack: _Pack, offset: int, depth: int) -> tuple[str, bytes]:
        if depth > MAX_DELTA_DEPTH:
            raise GitFormatError("delta chain too deep")
        handle = pack.file()
        handle.seek(offset)
        head = handle.read(64)
        byte = head[0]
        kind, size, shift, i = (byte >> 4) & 7, byte & 0x0F, 4, 1
        while byte & 0x80:
            byte = head[i]
            i += 1
            size |= (byte & 0x7F) << shift
            shift += 7
        if size > self.max_bytes:
            raise GitFormatError("packed object exceeds size limit")
        if kind in _TYPES:
            return _TYPES[kind], _inflate(handle, offset + i, size)
        if kind == _OFS_DELTA:
            byte = head[i]
            i += 1
            back = byte & 0x7F
            while byte & 0x80:
                byte = head[i]
                i += 1
                back = ((back + 1) << 7) | (byte & 0x7F)
            if back <= 0 or back > offset:
                raise GitFormatError("delta base offset out of range")
            base = self._read_at(pack, offset - back, depth + 1)
        elif kind == _REF_DELTA:
            base_sha = head[i : i + 20]
            i += 20
            found = self._read_loose(base_sha.hex()) or self._read_packed(base_sha, depth + 1)
            if found is None:
                raise GitFormatError("delta base object missing")
            base = found
        else:
            raise GitFormatError("unknown packed object type")
        delta = _inflate(handle, offset + i, size)
        return base[0], apply_delta(base[1], delta, self.max_bytes)


def parse_commit(data: bytes) -> tuple[str, list[str], int]:
    """(tree id, parent ids, committer timestamp) from a commit object."""
    tree, parents, when = "", [], 0
    for raw in data.split(b"\n"):
        if not raw:
            break
        line = raw.decode("utf-8", "replace")
        if line.startswith("tree "):
            tree = line[5:].strip()
        elif line.startswith("parent "):
            parents.append(line[7:].strip())
        elif line.startswith("committer "):
            parts = line.rsplit(" ", 2)
            when = int(parts[-2]) if len(parts) == 3 and parts[-2].isdigit() else 0
    if not _SHA_RE.match(tree):
        raise GitFormatError("commit without a tree")
    return tree, [p for p in parents if _SHA_RE.match(p)], when


def parse_tree(data: bytes) -> list[tuple[str, str, str]]:
    """(mode, name, object id) entries of a tree object."""
    entries: list[tuple[str, str, str]] = []
    pos = 0
    while pos < len(data):
        space = data.index(b" ", pos)
        nul = data.index(b"\x00", space)
        if nul + 21 > len(data):
            raise GitFormatError("truncated tree entry")
        mode = data[pos:space].decode("ascii", "replace")
        entries.append((mode, data[space + 1 : nul].decode("utf-8", "replace"), data[nul + 1 : nul + 21].hex()))
        pos = nul + 21
    return entries
