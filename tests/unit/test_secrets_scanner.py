"""SecretsScanner: file gathering, skip rules, allowlist handling, .env/.gitignore check, history."""

import hashlib
import zlib
from pathlib import Path

from vulnix.core.scanner import ScanKind, get_scanner
from vulnix.models import Confidence, FindingStatus, Severity
from vulnix.scanners.secrets.scanner import GitIgnore, SecretsScanner, compile_allowlist, is_git_ignored

GH_TOKEN = "ghp_" + "A1b2C3d4" * 4 + "Zz9x"  # synthetic, assembled at runtime
PW = "Sup3r" + "S3cr3t" + "Pw"
TOKEN_LINE = f'TOKEN = "{GH_TOKEN}"\n'


def write(root: Path, rel: str, content: str | bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content)


def by_rule(findings):
    return sorted((f.rule_id, f.target) for f in findings)


def test_registered_with_expected_identity():
    scanner = get_scanner("secrets")
    assert isinstance(scanner, SecretsScanner)
    assert (scanner.name, scanner.title, scanner.kind, scanner.stage) == ("secrets", "Secrets detection", ScanKind.SOURCE, 1)


async def test_scans_text_files_and_skips_lockfiles_minified_binary_and_excluded(tmp_path, source_ctx):
    write(tmp_path, "src/app.py", "import os\n" + TOKEN_LINE)
    write(tmp_path, "config/settings.yaml", f"db_password: {PW}\n")
    for skipped in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum",
                    "uv.lock", "composer.lock", "Gemfile.lock", "static/app.min.js", "static/app.js.map"):
        write(tmp_path, skipped, TOKEN_LINE)
    write(tmp_path, "blob.bin", b"\x00\x01\x02" + TOKEN_LINE.encode())
    write(tmp_path, "node_modules/pkg/index.js", TOKEN_LINE)
    write(tmp_path, "empty.py", "")
    ctx = source_ctx(tmp_path)
    findings = await SecretsScanner().run(ctx)
    assert by_rule(findings) == [
        ("SECRET-GENERIC-PASSWORD", "config/settings.yaml"),
        ("SECRET-GITHUB-TOKEN", "src/app.py"),
    ]
    token = next(f for f in findings if f.rule_id == "SECRET-GITHUB-TOKEN")
    assert (token.evidence[0].file, token.evidence[0].line) == ("src/app.py", 2)
    assert all(f.status is FindingStatus.POTENTIAL for f in findings)
    assert ctx.inventory.notes == []
    dumped = "".join(f.model_dump_json() for f in findings)
    assert GH_TOKEN not in dumped and PW not in dumped


async def test_oversized_file_is_skipped(tmp_path, source_ctx):
    write(tmp_path, "big.py", TOKEN_LINE + "# pad\n" * 1000)
    ctx = source_ctx(tmp_path)
    ctx.settings.max_file_bytes = 1000
    assert await SecretsScanner().run(ctx) == []


async def test_single_file_root_uses_the_file_name(tmp_path, source_ctx):
    write(tmp_path, "deploy.py", TOKEN_LINE)
    findings = await SecretsScanner().run(source_ctx(tmp_path / "deploy.py"))
    assert by_rule(findings) == [("SECRET-GITHUB-TOKEN", "deploy.py")]


async def test_settings_allowlist_and_invalid_regex_note(tmp_path, source_ctx):
    write(tmp_path, "app.py", TOKEN_LINE + f'DB_PASSWORD = "{PW}"\n')
    ctx = source_ctx(tmp_path)
    ctx.settings.secrets_allowlist = ["^ghp_A1b2", "([unclosed"]
    findings = await SecretsScanner().run(ctx)
    assert by_rule(findings) == [("SECRET-GENERIC-PASSWORD", "app.py")]
    assert len(ctx.inventory.notes) == 1
    assert ctx.inventory.notes[0].startswith(
        "secrets: allowlist entry #2 is not a valid regular expression and was ignored"
    )


def test_compile_allowlist():
    compiled, notes = compile_allowlist(["abc", "*bad", "x+"])
    assert [rx.pattern for rx in compiled] == ["abc", "x+"]
    assert len(notes) == 1 and "#2" in notes[0]
    assert compile_allowlist([]) == ([], [])


# -- .env not ignored -----------------------------------------------------------------------------
ENV_TEXT = f"APP_NAME=demo\nDEBUG=true\nDB_PASSWORD={PW}\nAPI_TOKEN=\n"


async def test_env_file_without_gitignore_is_reported(tmp_path, source_ctx):
    write(tmp_path, ".env", ENV_TEXT)
    findings = await SecretsScanner().run(source_ctx(tmp_path))
    assert by_rule(findings) == [("SECRET-ENV-FILE-TRACKED", ".env"), ("SECRET-GENERIC-PASSWORD", ".env")]
    f = next(f for f in findings if f.rule_id == "SECRET-ENV-FILE-TRACKED")
    assert (f.severity, f.confidence, f.status) == (Severity.LOW, Confidence.MEDIUM, FindingStatus.POTENTIAL)
    ev = f.evidence[0]
    assert ev.file == ".env" and ev.snippet is None and ev.redacted is True
    assert ev.data == {"variables": ["DB_PASSWORD"], "variable_count": 1, "gitignore_present": False}
    assert PW not in f.model_dump_json()


async def test_env_file_covered_by_gitignore_is_not_reported(tmp_path, source_ctx):
    # ignored by Git and never committed: the file stays on this machine, which is where secrets belong
    write(tmp_path, ".env", ENV_TEXT)
    write(tmp_path, ".gitignore", "# local\nnode_modules/\n.env\n")
    ctx = source_ctx(tmp_path)
    assert await SecretsScanner().run(ctx) == []
    assert any(".env are not reported" in note for note in ctx.inventory.notes)


async def test_ignored_env_file_that_was_committed_is_still_reported(tmp_path, source_ctx):
    write(tmp_path, ".env", ENV_TEXT)
    write(tmp_path, ".gitignore", ".env\n")
    git = tmp_path / ".git"
    blob = _put(git, b"blob", ENV_TEXT.encode())
    commit = _commit(git, _put(git, b"tree", b"100644 .env\x00" + bytes.fromhex(blob)), [], 1_700_000_000)
    write(git, "HEAD", "ref: refs/heads/main\n")
    write(git, "refs/heads/main", commit + "\n")
    findings = await SecretsScanner().run(source_ctx(tmp_path))
    assert by_rule(findings) == [("SECRET-GENERIC-PASSWORD", ".env")]


async def test_env_file_not_matched_by_existing_gitignore_is_reported(tmp_path, source_ctx):
    write(tmp_path, "services/api/.env.production", ENV_TEXT)
    write(tmp_path, ".gitignore", "*.log\n/.env\n")  # anchored to the root: does not cover the nested file
    findings = await SecretsScanner().run(source_ctx(tmp_path))
    tracked = [f for f in findings if f.rule_id == "SECRET-ENV-FILE-TRACKED"]
    assert [f.target for f in tracked] == ["services/api/.env.production"]
    assert tracked[0].evidence[0].data["gitignore_present"] is True


async def test_nested_gitignore_and_negation(tmp_path, source_ctx):
    write(tmp_path, "a/.env", ENV_TEXT)
    write(tmp_path, "a/.gitignore", ".env*\n")
    write(tmp_path, "b/.env", ENV_TEXT)
    write(tmp_path, "b/.gitignore", "!.env\n")
    write(tmp_path, ".gitignore", ".env\n")
    findings = await SecretsScanner().run(source_ctx(tmp_path))
    assert [f.target for f in findings if f.rule_id == "SECRET-ENV-FILE-TRACKED"] == ["b/.env"]


async def test_env_example_and_placeholder_only_env_files_are_not_reported(tmp_path, source_ctx):
    for name in (".env.example", ".env.sample", ".env.template"):
        write(tmp_path, name, ENV_TEXT)
    write(tmp_path, ".env", "APP_NAME=demo\nDB_PASSWORD=changeme\nAPI_KEY=${API_KEY}\nSECRET_KEY=\n")
    assert await SecretsScanner().run(source_ctx(tmp_path)) == []


def test_gitignore_matching_rules():
    rules = GitIgnore("# comment\n\n*.log\n/build\nsecrets/\ndocs/**/*.key\n!keep.log\n.env.*\n")
    assert rules.decision("debug.log") is True
    assert rules.decision("deep/dir/debug.log") is True
    assert rules.decision("keep.log") is False
    assert rules.decision("build/out.txt") is True  # anchored directory ignores its content
    assert rules.decision("src/build/out.txt") is None  # anchored: only at the top
    assert rules.decision("secrets/prod.env") is True
    assert rules.decision("x/secrets/prod.env") is True
    assert rules.decision("secrets") is None  # directory-only rule does not match a file named secrets
    assert rules.decision("docs/a/b/server.key") is True
    assert rules.decision("docs/server.key") is True
    assert rules.decision("other/server.key") is None
    assert rules.decision(".env.local") is True
    assert rules.decision(".env") is None
    nested = GitIgnore(".env\n", base="svc/api")
    assert nested.decision("svc/api/.env") is True
    assert nested.decision("svc/web/.env") is None
    assert is_git_ignored("svc/api/.env", [GitIgnore("*.log\n"), nested]) is True
    assert is_git_ignored("svc/api/.env", [GitIgnore(".env\n"), GitIgnore("!.env\n", base="svc/api")]) is False
    assert is_git_ignored("svc/api/.env", []) is False


# -- Git history through the scanner --------------------------------------------------------------
def _put(git: Path, kind: bytes, body: bytes) -> str:
    raw = kind + b" %d\x00" % len(body) + body
    sha = hashlib.sha1(raw).hexdigest()
    write(git, f"objects/{sha[:2]}/{sha[2:]}", zlib.compress(raw))
    return sha


def _commit(git: Path, tree: str, parents: list[str], when: int) -> str:
    who = f"T <t@example.invalid> {when} +0000"
    lines = [f"tree {tree}", *(f"parent {p}" for p in parents), f"author {who}", f"committer {who}", "", "msg", ""]
    return _put(git, b"commit", "\n".join(lines).encode())


async def test_history_findings_and_notes_are_merged(tmp_path, source_ctx):
    git = tmp_path / ".git"
    old_blob = _put(git, b"blob", TOKEN_LINE.encode())
    missing = "ab" * 20  # a blob that is in no loose object, so the (unsupported) pack is consulted
    tree1 = _put(git, b"tree", b"100644 gone.py\x00" + bytes.fromhex(missing) + b"100644 old.py\x00" + bytes.fromhex(old_blob))
    c1 = _commit(git, tree1, [], 1_700_000_000)
    c2 = _commit(git, _put(git, b"tree", b""), [c1], 1_700_000_100)
    write(git, "HEAD", "ref: refs/heads/main\n")
    write(git, "refs/heads/main", c2 + "\n")
    write(git, "objects/pack/pack-legacy.idx", b"\x00" * 2048)  # unsupported v1 index -> note
    write(tmp_path, "app.py", f'DB_PASSWORD = "{PW}"\n')
    ctx = source_ctx(tmp_path)
    findings = await SecretsScanner().run(ctx)
    assert by_rule(findings) == [
        ("SECRET-GENERIC-PASSWORD", "app.py"),
        ("SECRET-GITHUB-TOKEN", f"git:{c1[:12]}:old.py"),
    ]
    history = next(f for f in findings if f.rule_id == "SECRET-GITHUB-TOKEN")
    assert history.tags == ["git-history"]
    assert history.evidence[0].data["commit"] == c1
    assert history.evidence[0].data["path"] == "old.py"
    assert len(ctx.inventory.notes) == 2
    assert "unsupported format" in ctx.inventory.notes[0]
    assert ctx.inventory.notes[1].startswith("secrets: 1 Git object(s) were not scanned")
    assert GH_TOKEN not in "".join(f.model_dump_json() for f in findings)
    assert len({f.fingerprint for f in findings}) == 2


async def test_directory_without_git_has_no_history_findings_or_notes(tmp_path, source_ctx):
    write(tmp_path, "readme.txt", "nothing secret here\n")
    ctx = source_ctx(tmp_path)
    assert await SecretsScanner().run(ctx) == []
    assert ctx.inventory.notes == []
