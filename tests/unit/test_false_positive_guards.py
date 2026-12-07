"""Patterns that look like a finding by name only. Each has a twin that must still be reported."""

from __future__ import annotations

from pathlib import Path

from vulnix.core.config import Settings
from vulnix.core.scanner import ScanContext
from vulnix.scanners.secrets.analyzer import analyze_text
from vulnix.scanners.source_code import analyze_python

PW = "Sup3r" + "S3cr3t" + "Pw"  # synthetic


def sast(code: str) -> list[str]:
    return [f.rule_id for f in analyze_python(code, "app/module.py")]


def secrets(code: str, path: str = "app/module.py") -> list[str]:
    return [f.rule_id for f in analyze_text(code, path, [])]


# -- hardcoded credentials ------------------------------------------------------------------------
def test_api_documentation_examples_are_not_credentials():
    code = (
        "class Login(BaseModel):\n"
        f"    model_config = ConfigDict(json_schema_extra={{'examples': [{{'username': 'm', 'password': '{PW}'}}]}})\n"
        f"    password: str = Field(examples=['{PW}'])\n"
        "class Old(BaseModel):\n"
        "    class Config:\n"
        f"        schema_extra = {{'example': {{'password': '{PW}'}}}}\n"
    )
    assert sast(code) == []
    assert sast(f"settings = {{'password': '{PW}'}}\n") == ["SAST-PY-HARDCODED-CREDENTIAL"]


def test_event_and_enum_names_are_not_credentials():
    code = (
        "_OLD_NAMES = {\n"
        "    'auth.login_failed': 'LOGIN_FAILED',\n"
        "    'auth.token_reuse': 'TOKEN_REUSE',\n"
        "    'auth.password_change': 'PASSWORD_CHANGE',\n"
        "}\n"
        "class Reason(StrEnum):\n"
        "    TOKEN_REUSE = 'TOKEN_REUSE'\n"
        "    AUTH_EXPIRED = 'AUTH_EXPIRED'\n"
    )
    assert sast(code) == []
    assert secrets(code) == []
    assert secrets("API_TOKEN = 'q7Rz2Lm9Xc4Vb8NtK5Jh3Gf6'\n") == ["SECRET-GENERIC-API-KEY"]


def test_self_describing_development_key_is_a_placeholder():
    assert secrets("_DEV_JWT_SECRET = 'dev-only-signing-key-not-for-production'\n") == []
    assert secrets("JWT_SECRET = 'q7Rz2Lm9Xc4Vb8NtK5Jh3Gf6Ds1Ap0Zo'\n") == ["SECRET-JWT-SECRET"]


# -- password comparison --------------------------------------------------------------------------
def test_new_password_must_differ_from_current_is_not_a_login_check():
    assert sast("def change(new_password, current_password):\n    if new_password == current_password:\n        raise E\n") == []
    assert sast("def change(old_pwd, new_pwd):\n    return old_pwd != new_pwd\n") == []
    assert sast("def login(user, password):\n    return user.password == password\n") == ["SAST-PY-AUTH-WEAK"]
    assert sast("def change(user, new_password):\n    return new_password == user.password\n") == ["SAST-PY-AUTH-WEAK"]


# -- authorization --------------------------------------------------------------------------------
_HEAD = (
    "from typing import Annotated\n"
    "from fastapi import APIRouter, Depends\n"
    "from app.auth import AuthDep, require_permission\n"
    "from app.db import SessionDep, get_db\n"
    "from app.schemas import UserUpdate\n"
    "router = APIRouter()\n"
    "Remover = Annotated[User, Depends(require_permission('users', 'delete'))]\n"
    "Db = Annotated[Session, Depends(get_db)]\n"
)


def test_annotated_dependency_alias_counts_as_authorization():
    code = _HEAD + "@router.delete('/users/{user_id}')\ndef delete_user(actor: Remover, user_id: int, db: Db):\n    return 1\n"
    assert sast(code) == []


def test_dependency_built_by_a_call_counts_as_authorization():
    code = _HEAD + (
        "@router.delete('/users/{user_id}')\n"
        "def delete_user(user_id: int, actor=Depends(require_permission('users', 'delete'))):\n    return 1\n"
    )
    assert sast(code) == []


def test_imported_auth_alias_counts_as_authorization():
    code = _HEAD + "@router.delete('/users/{user_id}')\ndef delete_user(auth: AuthDep, user_id: int):\n    return 1\n"
    assert sast(code) == []


def test_handler_with_only_non_auth_dependencies_is_still_reported():
    code = _HEAD + (
        "@router.delete('/users/{user_id}')\n"
        "def delete_user(user_id: int, body: UserUpdate, db: Db, session: SessionDep):\n    return 1\n"
    )
    assert sast(code) == ["SAST-PY-AUTHZ-MISSING"]


# -- second checkouts -----------------------------------------------------------------------------
def test_linked_git_worktree_is_not_scanned_twice(tmp_path: Path):
    (tmp_path / "app.py").write_text("x = 1\n")
    copy = tmp_path / ".claude" / "worktrees" / "agent-1"
    copy.mkdir(parents=True)
    (copy / "app.py").write_text("x = 1\n")
    (copy / ".git").write_text(f"gitdir: {tmp_path}/.git/worktrees/agent-1\n")
    module = tmp_path / "shared" / "lib"
    module.mkdir(parents=True)
    (module / "lib.py").write_text("y = 1\n")
    (module / ".git").write_text("gitdir: ../../.git/modules/lib\n")  # a submodule stays in scope
    ctx = ScanContext(settings=Settings(data_dir=tmp_path / "data"), root=tmp_path)
    assert sorted(ctx.rel(p) for p in ctx.iter_files(suffixes=[".py"])) == ["app.py", "shared/lib/lib.py"]
    assert any("git worktree" in note for note in ctx.inventory.notes)


# -- secrets scanner: documentation and development defaults --------------------------------------
def test_secrets_scanner_skips_api_documentation_examples_and_gitleaks_marker():
    code = (
        "class Login(BaseModel):\n"
        "    model_config = ConfigDict(\n"
        f"        json_schema_extra={{'examples': [{{'password': '{PW}'}}]}},\n"
        "    )\n"
    )
    assert secrets(code) == []
    assert secrets(f"password = '{PW}'  # gitleaks:allow\n") == []
    assert secrets(f"password = '{PW}'\n") == ["SECRET-GENERIC-PASSWORD"]


def test_development_default_is_reported_once_an_env_file_uses_it():
    from vulnix.scanners.secrets.defaults import find_default_secrets_in_use

    value = "dev-only-signing-key-not-for-production"
    files = {"app/config.py": f'_DEV_JWT_SECRET = "{value}"\n', ".env": f"JWT_SECRET={value}\n"}
    assert [f.rule_id for f in find_default_secrets_in_use(files)] == ["SECRET-DEFAULT-IN-USE"]
    assert sast(f'_DEV_JWT_SECRET = "{value}"\n') == []
