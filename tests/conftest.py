from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from vulnix.core.config import Settings
from vulnix.core.net import SafeHttpClient
from vulnix.core.scanner import ScanContext
from vulnix.database import Database
from vulnix.intelligence.store import IntelStore

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    s = Settings(data_dir=tmp_path / "data")
    s.http.rate_limit_per_sec = 0
    return s


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(tmp_path / "test.db")
    yield database
    database.dispose()


@pytest.fixture
def store(db: Database) -> IntelStore:
    return IntelStore(db)


async def _public_resolver(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


@pytest.fixture
def make_http(settings: Settings):
    """Build a SafeHttpClient whose network is a handler function: handler(request) -> httpx.Response."""
    clients: list[SafeHttpClient] = []

    def _make(handler, *, hosts=("example.com",), resolver=_public_resolver, **scope) -> SafeHttpClient:
        settings.scope.allowed_hosts = list(hosts)
        for k, v in scope.items():
            setattr(settings.scope, k, v)
        client = SafeHttpClient(settings, transport=httpx.MockTransport(handler), resolver=resolver)
        clients.append(client)
        return client

    return _make


@pytest.fixture
def source_ctx(settings: Settings):
    def _make(root: Path) -> ScanContext:
        return ScanContext(settings=settings, root=root)

    return _make
