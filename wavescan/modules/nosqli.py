"""NoSQL injection — STUB, not yet implemented.

Intentionally inert (``implemented = False``): hidden from the CLI menu and
never run. Placeholder for the planned design only.

Planned approach (not yet implemented)
-----------------------
* Target JSON and form parameters consumed by document stores (e.g. MongoDB).
* Boolean differential using operator-injection payloads (``[$ne]``, ``[$gt]``,
  ``$where``) encoded for both query-string (``param[$ne]=``) and JSON bodies:
  confirm that an always-true operator returns a response that differs from an
  always-false one, mirroring the SQLi module's differential logic.
* Time-based confirmation via ``$where`` sleep for engines that permit it.
* Keep it evidence-based: compare against a captured baseline; never report on
  an error string or a single status code alone.

The differential engine this will share with the SQLi module is not factored out
yet, so this stays a stub rather than a half-working check.
"""

from __future__ import annotations

from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding
from wavescan.modules import Target, register
from wavescan.modules.base import BaseModule


@register
class NoSqlInjectionModule(BaseModule):
    name = "nosqli"
    description = "NoSQL injection (planned; shares the SQLi differential engine)"
    vuln_class = "nosql-injection"
    implemented = False

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        raise NotImplementedError("NoSQL injection detection is not implemented yet (see module docstring)")
