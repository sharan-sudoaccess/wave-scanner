"""Scope enforcement: the single gate every outbound request passes through.

Design notes
------------
* The allowlist is **explicit**. ``example.com`` matches only that host;
  subdomains require ``*.example.com``. Implicit subdomain matching is how
  scanners drift out of scope (``example.com`` must not authorise
  ``partner-app.example.com`` that a third party operates).
* A wildcard matches subdomains only, not the apex, and wildcards on a bare
  TLD (``*.com``) are refused outright.
* IP / CIDR entries (``10.0.0.0/24``) match IP-literal hosts only.
* Checks run in a fixed order: scheme -> host allowlist -> DNS resolution ->
  public-address check. Hosts that fail the allowlist are **never resolved**, so
  even DNS lookups do not leak to out-of-scope infrastructure.
* Unless ``allow_private`` is set, *every* address a host resolves to must be
  globally routable. This blocks an in-scope name that points at 127.0.0.1,
  RFC1918 space or 169.254.169.254 (cloud metadata).

Known limitation: the resolution done here and the connect done by ``requests``
are separate lookups, so a hostile DNS server for an in-scope name could answer
differently the second time (DNS rebinding). Pinning the connection to the
checked IP would close that gap; it is documented as a limitation instead
because targets are, by definition, systems you are authorised to test.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str], list[str]]

ALLOWED_SCHEMES = frozenset({"http", "https"})


class ScopeError(Exception):
    """Raised when a URL or host falls outside the permitted scope."""


def _parse_ip(text: str) -> IPAddress | None:
    try:
        # Strip an IPv6 zone index ("fe80::1%eth0") before parsing.
        return ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None


def normalize_host(host: str) -> str:
    """Lower-case a host, strip brackets / trailing dot, IDNA-encode names."""
    host = host.strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    ip = _parse_ip(host)
    if ip is not None:
        return ip.compressed
    if not host:
        raise ScopeError("empty hostname")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"invalid hostname: {host!r}") from exc


def is_public_address(ip: IPAddress) -> bool:
    """True if ``ip`` is globally routable (not private, loopback, link-local…)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped  # ::ffff:127.0.0.1 must count as loopback
    return ip.is_global and not ip.is_multicast


def default_resolver(host: str) -> list[str]:
    """Resolve ``host`` to every address the system resolver returns."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({str(info[4][0]) for info in infos})


@dataclass(frozen=True)
class ScopeEntry:
    """One parsed allowlist entry."""

    raw: str
    kind: Literal["host", "wildcard", "network"]
    host: str = ""
    network: IPNetwork | None = None

    def matches(self, host: str, ip: IPAddress | None) -> bool:
        if self.kind == "network":
            return ip is not None and self.network is not None and ip in self.network
        if self.kind == "host":
            return host == self.host
        return host.endswith("." + self.host)  # wildcard: subdomains only


def parse_scope_entry(raw: str) -> ScopeEntry:
    """Parse ``example.com``, ``*.example.com``, ``10.0.0.5`` or ``10.0.0.0/24``.

    A full URL is accepted for convenience and reduced to its host.
    """
    text = raw.strip()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    if not text:
        raise ValueError(f"empty scope entry: {raw!r}")

    try:
        return ScopeEntry(raw=raw, kind="network", network=ipaddress.ip_network(text, strict=False))
    except ValueError:
        pass

    if text.startswith("*."):
        suffix = normalize_host(text[2:])
        if "." not in suffix:
            raise ValueError(f"refusing over-broad wildcard scope entry: {raw!r}")
        return ScopeEntry(raw=raw, kind="wildcard", host=suffix)
    if "*" in text:
        raise ValueError(f"only a leading '*.' wildcard is supported: {raw!r}")
    return ScopeEntry(raw=raw, kind="host", host=normalize_host(text))


class ScopePolicy:
    """Allowlist plus private-address policy. Thread-safe.

    Args:
        entries: allowlist entries (see :func:`parse_scope_entry`).
        allow_private: permit hosts that resolve to non-public addresses.
        resolver: hostname -> list of IP strings; injectable for tests.
    """

    def __init__(
        self,
        entries: Iterable[str],
        *,
        allow_private: bool = False,
        resolver: Resolver | None = None,
    ) -> None:
        self._entries = tuple(parse_scope_entry(e) for e in entries)
        if not self._entries:
            raise ValueError("scope must contain at least one entry")
        self.allow_private = allow_private
        self._resolver = resolver or default_resolver
        self._resolved: dict[str, tuple[str, ...]] = {}
        self._lock = threading.Lock()

    @property
    def entries(self) -> tuple[str, ...]:
        return tuple(e.raw for e in self._entries)

    def host_in_scope(self, host: str) -> bool:
        """Pure allowlist check: no DNS, no private-range logic."""
        try:
            normalized = normalize_host(host)
        except ScopeError:
            return False
        ip = _parse_ip(normalized)
        return any(e.matches(normalized, ip) for e in self._entries)

    def check_url(self, url: str) -> str:
        """Validate ``url`` against the full policy.

        Returns:
            The normalized host.

        Raises:
            ScopeError: if the URL must not be requested.
        """
        parts = urlsplit(url)
        if parts.scheme.lower() not in ALLOWED_SCHEMES:
            raise ScopeError(f"unsupported scheme {parts.scheme!r} in {url!r}")
        if not parts.hostname:
            raise ScopeError(f"no host in URL {url!r}")
        host = normalize_host(parts.hostname)

        if not self.host_in_scope(host):
            raise ScopeError(f"host {host!r} is not in scope (allowed: {', '.join(self.entries)})")

        if not self.allow_private:
            addresses = self._addresses_for(host)
            blocked = [a for a in addresses if (ip := _parse_ip(a)) is None or not is_public_address(ip)]
            if blocked:
                raise ScopeError(
                    f"host {host!r} resolves to non-public address(es) {', '.join(blocked)}; "
                    "pass --allow-private only if this is an authorised internal/lab target"
                )
        return host

    def discover_host(self, host: str) -> tuple[str, ...] | None:
        """Return the public addresses of ``host`` if it is in scope and resolves,
        else ``None``. DNS only — makes no HTTP request. Used by the finder to
        confirm a candidate subdomain without ever touching an out-of-scope name.
        """
        try:
            self.check_url(f"http://{host}/")
            return self._addresses_for(normalize_host(host))
        except ScopeError:
            return None  # out of scope, unresolvable, or (without allow_private) non-public

    def _addresses_for(self, host: str) -> tuple[str, ...]:
        if _parse_ip(host) is not None:
            return (host,)
        with self._lock:
            cached = self._resolved.get(host)
        if cached is not None:
            return cached
        try:
            addresses = tuple(self._resolver(host))
        except OSError as exc:
            raise ScopeError(f"could not resolve {host!r}: {exc}") from exc
        if not addresses:
            raise ScopeError(f"{host!r} resolved to no addresses")
        with self._lock:
            self._resolved[host] = addresses
        return addresses
