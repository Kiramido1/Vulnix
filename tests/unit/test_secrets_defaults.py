from __future__ import annotations

from vulnix.models import FindingStatus, Severity
from vulnix.scanners.secrets.defaults import find_default_secrets_in_use

DEFAULT = "dev-secret-" + "change-me-in-production"
CODE = f'class Settings:\n    DEBUG: bool = False\n    SECRET_KEY: str = "{DEFAULT}"\n    JWT_ALGORITHM: str = "HS256"\n'


def test_env_file_using_the_published_default_is_reported_without_the_value():
    files = {"backend/app/core/config.py": CODE, "backend/.env": f"DEBUG=true\nSECRET_KEY={DEFAULT}\nJWT_ALGORITHM=HS256\n"}
    found = find_default_secrets_in_use(files)
    assert [(f.rule_id, f.severity, f.status, f.target, f.evidence[0].line) for f in found] == [
        ("SECRET-DEFAULT-IN-USE", Severity.HIGH, FindingStatus.CONFIRMED, "backend/.env", 2)]
    f = found[0]
    assert f.evidence[0].data == {"variable": "SECRET_KEY", "default_defined_in": "backend/app/core/config.py:3", "debug_enabled": True}
    assert "debug mode" in f.description and DEFAULT not in f.model_dump_json() and "change-me" not in f.model_dump_json()


def test_no_finding_when_the_environment_overrides_the_default_or_is_only_an_example():
    assert find_default_secrets_in_use({"config.py": CODE, ".env": "SECRET_KEY=" + "Zq8" + "x" * 40 + "\n"}) == []
    assert find_default_secrets_in_use({"config.py": CODE, ".env.example": f"SECRET_KEY={DEFAULT}\n"}) == []
    assert find_default_secrets_in_use({"config.py": CODE}) == []  # a default in code alone is a placeholder, not a finding
    assert find_default_secrets_in_use({".env": f"SECRET_KEY={DEFAULT}\n"}) == []  # nothing in code to compare with
    assert find_default_secrets_in_use({"config.py": CODE, ".env": f"OTHER_NAME={DEFAULT}\n"}) == []
    assert find_default_secrets_in_use({"tests/test_config.py": CODE, ".env": f"SECRET_KEY={DEFAULT}\n"}) == []  # test code is not a published default


def test_quoted_values_and_javascript_defaults():
    js = 'const JWT_SECRET = "insecure-default-jwt-secret";\n'
    found = find_default_secrets_in_use({"src/config.js": js, ".env.production": 'JWT_SECRET="insecure-default-jwt-secret"\n'})
    assert len(found) == 1 and found[0].evidence[0].data["debug_enabled"] is False and "debug mode" not in found[0].description
