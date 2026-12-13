"""Scanner module registry.

Modules register themselves with :func:`register`. Only modules with
``implemented = True`` are offered by the CLI, so stubs never appear as
working features.
"""

from __future__ import annotations

from wavescan.modules.base import BaseModule, Target

REGISTRY: dict[str, type[BaseModule]] = {}

# Order modules run and appear in `wave modules` (priority order from the spec).
# Decoupled from import order so the side-effect imports below can be sorted.
# Anything not listed falls to the end, alphabetically.
_DISPLAY_ORDER = ("xss", "sqli", "bac", "cmdi", "finder", "paramfinder", "misconfig", "ssrf", "nosqli")


def register(cls: type[BaseModule]) -> type[BaseModule]:
    """Class decorator adding a module to :data:`REGISTRY`."""
    if cls.name in REGISTRY:
        raise ValueError(f"duplicate module name: {cls.name}")
    REGISTRY[cls.name] = cls
    return cls


def _rank(name: str) -> tuple[int, str]:
    return (_DISPLAY_ORDER.index(name) if name in _DISPLAY_ORDER else len(_DISPLAY_ORDER), name)


def available_modules() -> dict[str, type[BaseModule]]:
    """Implemented modules only, in display order."""
    return {name: REGISTRY[name] for name in sorted(REGISTRY, key=_rank) if REGISTRY[name].implemented}


# Imported for their @register side effect; must follow register()/REGISTRY above.
from wavescan.modules import bac, cmdi, finder, misconfig, nosqli, paramfinder, sqli, ssrf, xss  # noqa: E402, F401

__all__ = ["REGISTRY", "BaseModule", "Target", "available_modules", "register"]
