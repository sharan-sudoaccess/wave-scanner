"""BaseModule: the contract every scanner module implements."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import ClassVar, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding
from wavescan.core.http import HttpClient
from wavescan.core.log import get_logger

Location = Literal["query", "data"]


@dataclass(frozen=True)
class Target:
    """A request to test. ``data`` holds form-encoded POST parameters."""

    url: str
    method: str = "GET"
    data: dict[str, str] = field(default_factory=dict)

    def query_params(self) -> list[tuple[str, str]]:
        return parse_qsl(urlsplit(self.url).query, keep_blank_values=True)


def testable_parameters(target: Target) -> list[tuple[Location, str]]:
    """Distinct (location, name) pairs an injection module can test."""
    names: list[tuple[Location, str]] = [("query", n) for n, _ in target.query_params()]
    names += [("data", n) for n in target.data]
    return list(dict.fromkeys(names))


def inject_parameter(target: Target, location: Location, name: str, value: str) -> tuple[str, dict[str, str]]:
    """Return ``(url, data)`` with one parameter replaced by ``value`` and the
    rest left at their baseline values."""
    if location == "data":
        data = dict(target.data)
        data[name] = value
        return target.url, data
    parts = urlsplit(target.url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    new_pairs = [(k, value if k == name else v) for k, v in pairs]
    return urlunsplit(parts._replace(query=urlencode(new_pairs))), dict(target.data)


class BaseModule(ABC):
    """Abstract scanner module.

    Subclasses set the class attributes and implement :meth:`run`. The shared
    :class:`HttpClient` is injected through the constructor rather than passed
    to ``run``, so every module automatically shares scope enforcement and the
    global rate limiter. ``run(target, config)`` keeps the signature from the
    spec.

    Contract for ``run``: capture a baseline, then return **only** findings
    backed by evidence that differs from it (see ``core.baseline``). Set
    ``implemented = False`` on stubs; the CLI hides them.
    """

    name: ClassVar[str]
    description: ClassVar[str]
    vuln_class: ClassVar[str]
    implemented: ClassVar[bool] = True

    def __init__(self, client: HttpClient) -> None:
        self.client = client
        self.log = get_logger(f"modules.{self.name}")

    @abstractmethod
    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        """Scan ``target`` and return confirmed / review-flagged findings."""
