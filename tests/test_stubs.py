"""SSRF and NoSQLi are stubs: registered, hidden from the menu, never faked."""

from __future__ import annotations

import pytest

from wavescan.modules import REGISTRY, available_modules


@pytest.mark.parametrize("name", ["ssrf", "nosqli"])
def test_stub_registered_but_not_implemented(name: str) -> None:
    assert name in REGISTRY
    assert REGISTRY[name].implemented is False
    assert name not in available_modules()
