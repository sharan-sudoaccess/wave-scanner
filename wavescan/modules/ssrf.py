"""Server-Side Request Forgery (SSRF) — STUB, not yet implemented.

Intentionally inert (``implemented = False``), so it is hidden from the CLI
menu and never runs. It exists to mark the planned design, not to fake a
feature.

Planned approach (not yet implemented)
-----------------------
* Identify parameters that take a URL/host (``url``, ``uri``, ``image``,
  ``callback``, ``webhook``, ``dest`` ...).
* Confirmation requires an out-of-band (OAST) collaborator the operator
  controls: inject a unique collaborator subdomain and confirm an inbound
  DNS/HTTP hit, so detection is evidence-based rather than guessed.
* Blind SSRF falls back to timing/differential signals (open vs closed internal
  port) only as a low-confidence, manual-review signal.
* Safety: default to the operator's collaborator only; never target cloud
  metadata (169.254.169.254) or internal ranges unless the engagement
  explicitly authorizes it. Respect scope and --allow-private.

No OAST transport ships yet, so there is nothing to confirm against; returning
findings now would be dishonest.
"""

from __future__ import annotations

from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding
from wavescan.modules import Target, register
from wavescan.modules.base import BaseModule


@register
class SsrfModule(BaseModule):
    name = "ssrf"
    description = "Server-Side Request Forgery (planned; needs an OAST collaborator)"
    vuln_class = "ssrf"
    implemented = False

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        raise NotImplementedError("SSRF detection is not implemented yet (see module docstring)")
