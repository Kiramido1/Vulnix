"""Git history scanning against repositories written by hand (loose objects and a pack), never via git."""

import hashlib
import struct
import zlib
from pathlib import Path

import pytest

from vulnix.core.config import Settings
from vulnix.models import FindingStatus, Severity
from vulnix.scanners.secrets import git_history
from vulnix.scanners.secrets.git_history import scan_git_history
from vulnix.scanners.secrets.git_objects import GitRepo, apply_delta, parse_commit, parse_tree
from vulnix.utils.redact import MASK

GH_TOKEN = "ghp_" + "A1b2C3d4" * 4 + "Zz9x"  # synthetic, assembled at runtime
PW = "Sup3r" + "S3cr3t" + "Pw"
SECRET_FILE = f'# settings\nGITHUB_TOKEN = "{GH_TOKEN}"\n'.encode()
CLEAN_FILE = b'# settings\nGITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\n'
README = b"# demo project\n"


def sha_of(kind: bytes, body: bytes) -> str:
    return hashlib.sha1(kind + b" %d\x00" % len(body) + body).hexdigest()


class Repo:
    """Writes loose objects exactly as Git stores them: zlib('<type> <size>\\0<body>') at objects/xx/yyyy."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.git = root / ".git"
        (self.git / "objects").mkdir(parents=True)
        (self.git / "refs" / "heads").mkdir(parents=True)
        (self.git / "HEAD").write_text("ref: refs/heads/main\n")
        self.clock = 1_700_000_000

    def put(self, kind: bytes, body: bytes) -> str:
        sha = sha_of(kind, body)
        path = self.git / "objects" / sha[:2] / sha[2:]
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(zlib.compress(kind + b" %d\x00" % len(body) + body))
        return sha

    def blob(self, data: bytes) -> str:
        return self.put(b"blob", data)

    def tree(self, entries: dict[str, tuple[str, str]]) -> str:
        """entries: name -> (mode, sha). Directories use mode '40000'."""
        ordered = sorted(entries.items(), key=lambda kv: kv[0] + ("/" if kv[1][0] == "40000" else ""))
        body = b"".join(f"{mode} {name}".encode() + b"\x00" + bytes.fromhex(sha) for name, (mode, sha) in ordered)
        return self.put(b"tree", body)

    def commit(self, tree: str, parents: list[str], message: str = "change") -> str:
        self.clock += 60
        who = f"Test Author <author@example.invalid> {self.clock} +0000"
        lines = [f"tree {tree}", *(f"parent {p}" for p in parents), f"author {who}", f"committer {who}", "", message, ""]
        return self.put(b"commit", "\n".join(lines).encode())

    def branch(self, name: str, sha: str) -> None:
        path = self.git / "refs" / "heads" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(sha + "\n")


@pytest.fixture
def cfg(tmp_path: Path) -> Settings:
    return Settings(data_dir=tmp_path / "data")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    root = tmp_path / "proj"
    root.mkdir()
    return Repo(root)


def removed_secret_history(repo: Repo) -> tuple[str, str]:
    """Commit 1 adds config.py with a token, commit 2 deletes it. Working tree = commit 2."""
    readme = repo.blob(README)
    c1 = repo.commit(repo.tree({"README.md": ("100644", readme), "config.py": ("100644", repo.blob(SECRET_FILE))}), [])
    c2 = repo.commit(repo.tree({"README.md": ("100644", readme)}), [c1], "remove secret")
    repo.branch("main", c2)
    (repo.root / "README.md").write_bytes(README)
    return c1, c2


def test_object_helper_matches_known_git_ids():
    # well-known ids of the empty blob and the empty tree
    assert sha_of(b"blob", b"") == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    assert sha_of(b"tree", b"") == "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def test_secret_removed_by_a_later_commit_is_reported_from_history(repo, cfg):
    c1, _ = removed_secret_history(repo)
    findings, notes = scan_git_history(repo.root, cfg, [])
    assert notes == []
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "SECRET-GITHUB-TOKEN"
    assert f.severity is Severity.CRITICAL
    assert f.status is FindingStatus.POTENTIAL
    assert f.tags == ["git-history"]
    assert f.target == f"git:{c1[:12]}:config.py"
    ev = f.evidence[0]
    assert ev.data["commit"] == c1
    assert len(ev.data["commit"]) == 40
    assert ev.data["path"] == "config.py"
    assert (ev.file, ev.line, ev.redacted) == ("config.py", 2, True)
    assert ev.snippet == f'GITHUB_TOKEN = "{MASK}"'
    assert "present in the repository history" in f.description
    assert "not in the scanned working tree" in f.description
    assert f.remediation.startswith("Rotate or revoke the credential first")
    assert "purge the file version from Git history" in f.remediation
    dumped = f.model_dump_json()
    assert GH_TOKEN not in dumped
    assert not any(GH_TOKEN[i : i + 6] in dumped for i in range(4, len(GH_TOKEN) - 5))


def test_secret_replaced_in_a_file_that_still_exists(repo, cfg):
    c1 = repo.commit(repo.tree({"config.py": ("100644", repo.blob(SECRET_FILE))}), [])
    c2 = repo.commit(repo.tree({"config.py": ("100644", repo.blob(CLEAN_FILE))}), [c1])
    repo.branch("main", c2)
    (repo.root / "config.py").write_bytes(CLEAN_FILE)
    findings, _ = scan_git_history(repo.root, cfg, [])
    assert [(f.rule_id, f.evidence[0].data["commit"]) for f in findings] == [("SECRET-GITHUB-TOKEN", c1)]


def test_versions_identical_to_the_working_tree_are_not_reported(repo, cfg):
    c1 = repo.commit(repo.tree({"config.py": ("100644", repo.blob(SECRET_FILE))}), [])
    repo.branch("main", c1)
    (repo.root / "config.py").write_bytes(SECRET_FILE)
    assert scan_git_history(repo.root, cfg, []) == ([], [])


def test_secret_still_in_the_edited_working_file_is_left_to_the_working_tree_scan(repo, cfg):
    c1 = repo.commit(repo.tree({"config.py": ("100644", repo.blob(SECRET_FILE))}), [])
    repo.branch("main", c1)
    (repo.root / "config.py").write_bytes(SECRET_FILE + b"DEBUG = False\n")  # uncommitted edit, token unchanged
    assert scan_git_history(repo.root, cfg, []) == ([], [])


def test_secret_is_attributed_to_the_oldest_commit_and_reported_once(repo, cfg):
    blob_v1 = repo.blob(SECRET_FILE)
    blob_v2 = repo.blob(SECRET_FILE + b"DEBUG = True\n")  # token survives an unrelated edit
    c1 = repo.commit(repo.tree({"config.py": ("100644", blob_v1)}), [])
    c2 = repo.commit(repo.tree({"config.py": ("100644", blob_v2)}), [c1])
    c3 = repo.commit(repo.tree({}), [c2])
    repo.branch("main", c3)
    findings, _ = scan_git_history(repo.root, cfg, [])
    assert [f.evidence[0].data["commit"] for f in findings] == [c1]


def test_nested_paths_other_branches_and_packed_refs(repo, cfg):
    conf_dir = repo.tree({"db.py": ("100644", repo.blob(f'DB_PASSWORD = "{PW}"\n'.encode()))})
    src = repo.tree({"conf": ("40000", conf_dir)})
    base = repo.commit(repo.tree({"src": ("40000", src)}), [])
    main = repo.commit(repo.tree({}), [base])
    repo.branch("main", main)
    side = repo.commit(repo.tree({"deploy.sh": ("100644", repo.blob(f"export TOKEN={GH_TOKEN}\n".encode()))}), [base])
    (repo.git / "packed-refs").write_text(f"# pack-refs with: peeled fully-peeled sorted\n{side} refs/heads/feature/x\n")
    findings, _ = scan_git_history(repo.root, cfg, [])
    got = sorted((f.rule_id, f.evidence[0].data["path"], f.evidence[0].data["commit"]) for f in findings)
    assert got == sorted([
        ("SECRET-GENERIC-PASSWORD", "src/conf/db.py", base),
        ("SECRET-GITHUB-TOKEN", "deploy.sh", side),
    ])


def test_detached_head_and_annotated_tag(repo, cfg):
    c1 = repo.commit(repo.tree({"config.py": ("100644", repo.blob(SECRET_FILE))}), [])
    c2 = repo.commit(repo.tree({}), [c1])
    (repo.git / "HEAD").write_text(c2 + "\n")
    assert [f.evidence[0].data["commit"] for f in scan_git_history(repo.root, cfg, [])[0]] == [c1]
    # only an annotated tag points at the history
    other = repo.commit(repo.tree({"k.py": ("100644", repo.blob(f'DB_PASSWORD = "{PW}"\n'.encode()))}), [])
    tag = repo.put(b"tag", f"object {other}\ntype commit\ntag v1\ntagger T <t@example.invalid> 1 +0000\n\nv1\n".encode())
    (repo.git / "refs" / "tags").mkdir()
    (repo.git / "refs" / "tags" / "v1").write_text(tag + "\n")
    commits = {f.evidence[0].data["commit"] for f in scan_git_history(repo.root, cfg, [])[0]}
    assert commits == {c1, other}


def test_allowlist_suppression_excludes_and_lockfiles_apply_to_history(repo, cfg):
    import re

    blob = repo.blob(SECRET_FILE)
    c1 = repo.commit(repo.tree({
        "config.py": ("100644", blob),
        "node_modules": ("40000", repo.tree({"x.py": ("100644", blob)})),
        "yarn.lock": ("100644", blob),
        "ignored.py": ("100644", repo.blob(f'T = "{GH_TOKEN}"  # vulnix:ignore\n'.encode())),
    }), [])
    repo.branch("main", repo.commit(repo.tree({}), [c1]))
    findings, _ = scan_git_history(repo.root, cfg, [])
    assert [f.evidence[0].data["path"] for f in findings] == ["config.py"]
    assert scan_git_history(repo.root, cfg, [re.compile("^ghp_")]) == ([], [])


def test_no_git_directory_returns_nothing(tmp_path, cfg):
    assert scan_git_history(tmp_path, cfg, []) == ([], [])
    assert scan_git_history(tmp_path / "missing", cfg, []) == ([], [])


def test_git_pointer_file_is_noted(tmp_path, cfg):
    (tmp_path / ".git").write_text("gitdir: ../elsewhere/.git/worktrees/x\n")
    findings, notes = scan_git_history(tmp_path, cfg, [])
    assert findings == []
    assert len(notes) == 1 and "pointer file" in notes[0]


def test_commit_limit_is_enforced_and_noted(repo, cfg, monkeypatch):
    removed_secret_history(repo)  # secret only in the older of two commits
    monkeypatch.setattr(git_history, "MAX_COMMITS", 1)
    findings, notes = scan_git_history(repo.root, cfg, [])
    assert findings == []
    assert notes == ["secrets: Git history scan covered the newest 1 commits; older history was not scanned."]


def test_time_budget_is_enforced_and_noted(repo, cfg, monkeypatch):
    removed_secret_history(repo)
    monkeypatch.setattr(git_history, "TIME_BUDGET_SECONDS", -1.0)
    findings, notes = scan_git_history(repo.root, cfg, [])
    assert findings == []
    assert len(notes) == 1 and "time budget" in notes[0]


def test_oversized_and_binary_blobs_are_skipped(repo, tmp_path):
    big = SECRET_FILE + b"# padding\n" * 400
    c1 = repo.commit(repo.tree({
        "big.py": ("100644", repo.blob(big)),
        "bin.dat": ("100644", repo.blob(b"\x00\x01" + SECRET_FILE)),
    }), [])
    repo.branch("main", repo.commit(repo.tree({}), [c1]))
    findings, notes = scan_git_history(repo.root, Settings(data_dir=tmp_path / "d", max_file_bytes=2000), [])
    assert findings == []
    assert len(notes) == 1 and notes[0].startswith("secrets: 1 Git object(s) were not scanned")


def test_missing_objects_and_corrupt_repository_do_not_crash(repo, cfg):
    removed_secret_history(repo)
    blob_sha = sha_of(b"blob", SECRET_FILE)
    (repo.git / "objects" / blob_sha[:2] / blob_sha[2:]).write_bytes(b"not zlib data")
    findings, notes = scan_git_history(repo.root, cfg, [])
    assert findings == []
    assert len(notes) == 1 and "1 Git object(s) were not scanned" in notes[0]
    (repo.git / "refs" / "heads" / "main").write_text("f" * 40 + "\n")  # ref to a missing commit
    findings, notes = scan_git_history(repo.root, cfg, [])
    assert findings == []


def test_sha256_repository_is_noted_not_scanned(repo, cfg):
    removed_secret_history(repo)
    (repo.git / "config").write_text("[extensions]\n\tobjectformat = sha256\n")
    findings, notes = scan_git_history(repo.root, cfg, [])
    assert findings == []
    assert notes == ["secrets: Git history not scanned (SHA-256 object format is not supported)."]


def test_tree_path_traversal_names_are_ignored(repo, cfg, tmp_path):
    (tmp_path / "outside.py").write_bytes(SECRET_FILE)
    c1 = repo.commit(repo.tree({"..": ("40000", repo.tree({"outside.py": ("100644", repo.blob(SECRET_FILE))}))}), [])
    repo.branch("main", c1)
    assert scan_git_history(repo.root, cfg, [])[0] == []


# -- object parsing -----------------------------------------------------------------------------
def test_parse_commit_and_tree():
    tree_sha, parent = "a" * 40, "b" * 40
    raw = f"tree {tree_sha}\nparent {parent}\nauthor A <a@example.invalid> 5 +0000\n" \
          f"committer C <c@example.invalid> 1700000123 +0200\n\nmessage\n".encode()
    assert parse_commit(raw) == (tree_sha, [parent], 1700000123)
    body = b"100644 a.txt\x00" + bytes.fromhex("01" * 20) + b"40000 dir\x00" + bytes.fromhex("02" * 20)
    assert parse_tree(body) == [("100644", "a.txt", "01" * 20), ("40000", "dir", "02" * 20)]


def test_apply_delta_copy_and_insert():
    base = b"hello world"
    # sizes 11 -> 9; copy offset 6 size 5 ("world"), insert 4 bytes "!abc"
    delta = bytes([11, 9, 0x80 | 0x01 | 0x10, 6, 5, 4]) + b"!abc"
    assert apply_delta(base, delta, 100) == b"world!abc"
    with pytest.raises(ValueError):
        apply_delta(base, delta, 5)  # result larger than the limit
    with pytest.raises(ValueError):
        apply_delta(b"other", delta, 100)  # base size mismatch


# -- packfiles ------------------------------------------------------------------------------------
def _entry_header(kind: int, size: int) -> bytes:
    first = (kind << 4) | (size & 0x0F)
    size >>= 4
    out = bytearray()
    while size:
        out.append(first | 0x80)
        first = size & 0x7F
        size >>= 7
    out.append(first)
    return bytes(out)


def _ofs(distance: int) -> bytes:
    out = [distance & 0x7F]
    distance >>= 7
    while distance:
        distance -= 1
        out.append(0x80 | (distance & 0x7F))
        distance >>= 7
    return bytes(reversed(out))


def _size_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _delta(base: bytes, keep: int, tail: bytes) -> bytes:
    """Delta = copy base[0:keep] (keep < 256) + insert tail (len < 128)."""
    return _size_varint(len(base)) + _size_varint(keep + len(tail)) + bytes([0x80 | 0x10, keep, len(tail)]) + tail


def write_pack(git: Path, objects: list[tuple[str, str, bytes, object]]) -> None:
    """objects: (sha, how, payload, base) with how in plain-commit/-tree/-blob, 'ofs' (base = index), 'ref' (base = sha)."""
    kinds = {"plain-commit": 1, "plain-tree": 2, "plain-blob": 3}
    pack = bytearray(b"PACK" + struct.pack(">II", 2, len(objects)))
    offsets: list[int] = []
    for _, how, payload, base in objects:
        offsets.append(len(pack))
        if how in kinds:
            pack += _entry_header(kinds[how], len(payload))
        elif how == "ofs":
            pack += _entry_header(6, len(payload)) + _ofs(offsets[-1] - offsets[base])
        else:
            pack += _entry_header(7, len(payload)) + bytes.fromhex(base)
        pack += zlib.compress(payload)
    pack += hashlib.sha1(pack).digest()
    order = sorted(range(len(objects)), key=lambda i: objects[i][0])
    fanout = [sum(1 for o in objects if int(o[0][:2], 16) <= b) for b in range(256)]
    idx = bytearray(b"\xfftOc" + struct.pack(">I", 2) + struct.pack(">256I", *fanout))
    idx += b"".join(bytes.fromhex(objects[i][0]) for i in order)
    idx += b"".join(struct.pack(">I", 0) for _ in order)  # CRC32 column (not verified by the reader)
    idx += b"".join(struct.pack(">I", offsets[i]) for i in order)
    idx += bytes(pack[-20:])
    idx += hashlib.sha1(idx).digest()
    pack_dir = git / "objects" / "pack"
    pack_dir.mkdir(parents=True)
    (pack_dir / "pack-test.pack").write_bytes(pack)
    (pack_dir / "pack-test.idx").write_bytes(idx)


def test_history_stored_in_a_packfile_with_deltas(tmp_path, cfg):
    root = tmp_path / "packed"
    git = root / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/main\n")
    base_blob = b"# settings\nDEBUG = False\nNAME = 'demo'\n"
    token_blob = base_blob[:11] + f'GITHUB_TOKEN = "{GH_TOKEN}"\n'.encode()  # OFS_DELTA against base_blob
    pw_blob = base_blob[:11] + f'DB_PASSWORD = "{PW}"\n'.encode()  # REF_DELTA against base_blob
    ids = {name: sha_of(b"blob", data) for name, data in (("base", base_blob), ("token", token_blob), ("pw", pw_blob))}

    def tree_body(entries: dict[str, str]) -> bytes:
        return b"".join(f"100644 {n}".encode() + b"\x00" + bytes.fromhex(s) for n, s in sorted(entries.items()))

    tree1 = tree_body({"a.py": ids["token"], "b.py": ids["pw"], "c.py": ids["base"]})
    tree2 = tree_body({"c.py": ids["base"]})
    who = "T <t@example.invalid> {} +0000"
    commit1 = f"tree {sha_of(b'tree', tree1)}\nauthor {who.format(100)}\ncommitter {who.format(100)}\n\none\n".encode()
    c1 = sha_of(b"commit", commit1)
    commit2 = (f"tree {sha_of(b'tree', tree2)}\nparent {c1}\nauthor {who.format(200)}\n"
               f"committer {who.format(200)}\n\ntwo\n").encode()
    c2 = sha_of(b"commit", commit2)
    write_pack(git, [
        (ids["base"], "plain-blob", base_blob, None),
        (ids["token"], "ofs", _delta(base_blob, 11, token_blob[11:]), 0),
        (ids["pw"], "ref", _delta(base_blob, 11, pw_blob[11:]), ids["base"]),
        (sha_of(b"tree", tree1), "plain-tree", tree1, None),
        (sha_of(b"tree", tree2), "plain-tree", tree2, None),
        (c1, "plain-commit", commit1, None),
        (c2, "plain-commit", commit2, None),
    ])
    (git / "packed-refs").write_text(f"{c2} refs/heads/main\n")
    (root / "c.py").write_bytes(base_blob)

    with GitRepo(git, 1_000_000) as packed:
        assert packed.read(ids["base"]) == ("blob", base_blob)
        assert packed.read(ids["token"]) == ("blob", token_blob)
        assert packed.read(ids["pw"]) == ("blob", pw_blob)
        assert packed.read(c2) == ("commit", commit2)
        assert packed.read("0" * 40) is None
        assert packed.head() == c2

    findings, notes = scan_git_history(root, cfg, [])
    assert notes == []
    assert sorted((f.rule_id, f.evidence[0].data["path"], f.evidence[0].data["commit"]) for f in findings) == [
        ("SECRET-GENERIC-PASSWORD", "b.py", c1),
        ("SECRET-GITHUB-TOKEN", "a.py", c1),
    ]
    dumped = "".join(f.model_dump_json() for f in findings)
    assert GH_TOKEN not in dumped and PW not in dumped


def test_unsupported_pack_index_is_noted(repo, cfg):
    removed_secret_history(repo)
    blob_sha = sha_of(b"blob", SECRET_FILE)
    (repo.git / "objects" / blob_sha[:2] / blob_sha[2:]).unlink()  # pretend the blob lives only in the pack
    pack_dir = repo.git / "objects" / "pack"
    pack_dir.mkdir()
    (pack_dir / "pack-old.idx").write_bytes(b"\x00" * 2048)  # version 1 index
    findings, notes = scan_git_history(repo.root, cfg, [])
    assert findings == []
    assert any("unsupported format" in n for n in notes)
    assert any("1 Git object(s) were not scanned" in n for n in notes)
