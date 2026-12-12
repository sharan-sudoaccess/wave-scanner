"""Shared fixtures. Tests only ever talk to the local mock server."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.mockserver import MockServer
from wavescan.core.config import ScanConfig
from wavescan.core.http import HttpClient
from wavescan.core.scope import ScopePolicy


@pytest.fixture
def mock_server() -> Iterator[MockServer]:
    with MockServer() as server:
        yield server


@pytest.fixture
def make_config(tmp_path: Path) -> Callable[..., ScanConfig]:
    """Config scoped to 127.0.0.1 (with --allow-private, since it is loopback)
    and a high rate limit so the suite stays fast."""

    def factory(**overrides: Any) -> ScanConfig:
        params: dict[str, Any] = {
            "scope": ScopePolicy(["127.0.0.1"], allow_private=True),
            "rate_limit": 1000.0,
            "timeout": 5.0,
            "output_dir": tmp_path / "wave-output",
        }
        params.update(overrides)
        return ScanConfig(**params)

    return factory


@pytest.fixture
def client(make_config: Callable[..., ScanConfig]) -> Iterator[HttpClient]:
    with HttpClient(make_config()) as http:
        yield http
