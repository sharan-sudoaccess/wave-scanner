"""Authorization gate shown before any scan."""

from __future__ import annotations

DISCLAIMER = """\
================================================================================
 WAVE: authorized security testing only
--------------------------------------------------------------------------------
 Scanning systems without the owner's explicit permission is illegal in most
 jurisdictions. Only run WAVE against targets you own or have WRITTEN
 authorization to test, and only within the scope of that authorization.
 You are solely responsible for how you use this tool.
================================================================================"""


class AuthorizationError(Exception):
    """Raised when the operator has not confirmed authorization."""


def require_authorization(confirmed: bool) -> None:
    """Refuse to continue unless the operator passed ``--i-have-authorization``."""
    if not confirmed:
        raise AuthorizationError(
            "refusing to scan: re-run with --i-have-authorization to confirm you have "
            "written permission to test every in-scope target"
        )
