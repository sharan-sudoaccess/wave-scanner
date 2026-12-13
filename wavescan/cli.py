"""Command-line entry point: ``wave scan …`` / ``wave modules``.

Order of gates in ``scan`` (each one fails closed, before any network traffic):
  1. print the disclaimer
  2. require --i-have-authorization
  3. parse scope; every --target must pass the full scope check (allowlist +
     private-range policy) as a pre-flight step
  4. validate module selection and the output directory
Only then is the first request sent.

Exit codes: 0 = scan completed, 2 = refused / bad usage, 3 = runtime error.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from wavescan import __version__
from wavescan.core.authorization import (
    DISCLAIMER,
    AuthorizationError,
    require_authorization,
)
from wavescan.core.config import (
    DEFAULT_OUTPUT_DIR,
    DEFAULT_RATE_LIMIT,
    BacOptions,
    ScanConfig,
    prepare_output_dir,
)
from wavescan.core.evidence import Finding, deduplicate
from wavescan.core.http import HttpClient, RequestFailed
from wavescan.core.log import get_logger, setup_logging
from wavescan.core.scope import ScopeError, ScopePolicy
from wavescan.modules import Target, available_modules
from wavescan.reporting import console
from wavescan.reporting.html_report import write_html_report
from wavescan.reporting.json_report import build_report, write_json_report

EXIT_OK = 0
EXIT_REFUSED = 2
EXIT_ERROR = 3

log = get_logger("cli")


def _parse_header(raw: str) -> tuple[str, str]:
    name, sep, value = raw.partition(":")
    if not sep or not name.strip():
        raise argparse.ArgumentTypeError(f"header must look like 'Name: value', got {raw!r}")
    return name.strip(), value.strip()


def _parse_cookies(raw: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in raw.split(";"):
        if not part.strip():
            continue
        name, sep, value = part.partition("=")
        if not sep or not name.strip():
            raise argparse.ArgumentTypeError(f"cookie must look like 'name=value', got {part!r}")
        cookies[name.strip()] = value.strip()
    return cookies


def _read_wordlist(path: Path | None) -> tuple[str, ...]:
    """Read a newline-delimited wordlist, ignoring blanks and ``#`` comments."""
    if path is None:
        return ()
    lines = path.read_text(encoding="utf-8").splitlines()
    return tuple(w.strip() for w in lines if w.strip() and not w.lstrip().startswith("#"))


def _positive_float(raw: str) -> float:
    value = float(raw)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return value


def _non_negative_float(raw: str) -> float:
    value = float(raw)
    if value < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wave-scanner",
        description="WAVE: evidence-based web vulnerability scanner (authorized testing only).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("modules", help="list implemented scanner modules")

    scan = sub.add_parser("scan", help="scan one or more in-scope targets")
    scan.add_argument("-t", "--target", action="append", required=True, metavar="URL",
                      help="target URL (repeatable); parameters in the query string are tested")
    scan.add_argument("--scope", action="append", required=True, metavar="ENTRY",
                      help="allowed host: example.com, *.example.com, 10.0.0.5 or 10.0.0.0/24 (repeatable)")
    scan.add_argument("--i-have-authorization", action="store_true",
                      help="confirm you have written permission to test every in-scope target")
    scan.add_argument("--allow-private", action="store_true",
                      help="permit targets resolving to private/loopback/link-local addresses (labs)")
    scan.add_argument("-m", "--modules", metavar="NAMES",
                      help="comma-separated module names (default: all implemented)")
    scan.add_argument("--rate", type=_positive_float, default=DEFAULT_RATE_LIMIT, metavar="REQ/S",
                      help=f"max requests per second across all sessions (default: {DEFAULT_RATE_LIMIT})")
    scan.add_argument("--delay", type=_non_negative_float, default=0.0, metavar="SECONDS",
                      help="minimum delay between requests; the stricter of --rate/--delay wins")
    scan.add_argument("--timeout", type=_positive_float, default=10.0, metavar="SECONDS")
    scan.add_argument("-H", "--header", action="append", type=_parse_header, default=[], metavar="'Name: value'",
                      help="extra header for the primary session (repeatable)")
    scan.add_argument("--cookie", type=_parse_cookies, default={}, metavar="'a=1; b=2'",
                      help="cookies for the primary session")
    scan.add_argument("--proxy", metavar="URL", help="HTTP(S) proxy, e.g. http://127.0.0.1:8080 for Burp")

    bac = scan.add_argument_group("broken access control / IDOR")
    bac.add_argument("--sensitive-pattern", action="append", default=[], metavar="REGEX",
                     help="regex identifying protected data in responses; required to enable BAC testing (repeatable)")
    bac.add_argument("--second-cookie", type=_parse_cookies, default={}, metavar="'a=1; b=2'",
                     help="cookies for a SECOND user session (enables horizontal-IDOR testing; "
                          "omit to test unauthenticated access)")
    bac.add_argument("--second-header", action="append", type=_parse_header, default=[], metavar="'Name: value'",
                     help="header for the second user session (repeatable)")
    bac.add_argument("--bac-control-url", metavar="URL",
                     help="a URL expected NOT to contain the sensitive data; "
                          "used to exclude boilerplate false positives")

    other = scan.add_argument_group("command injection & discovery")
    other.add_argument("--cmdi-delay", type=_positive_float, default=5.0, metavar="SECONDS",
                       help="injected delay for time-based command-injection confirmation (default: 5)")
    other.add_argument("--sqli-delay", type=_positive_float, default=5.0, metavar="SECONDS",
                       help="injected delay for time-based SQL-injection confirmation (default: 5)")
    other.add_argument("--finder-workers", type=int, default=10, metavar="N",
                       help="concurrent requests for the subdomain/endpoint finder (default: 10)")
    other.add_argument("--subdomain-wordlist", type=Path, metavar="FILE",
                       help="newline-delimited subdomain labels (default: built-in list)")
    other.add_argument("--path-wordlist", type=Path, metavar="FILE",
                       help="newline-delimited paths for endpoint discovery (default: built-in list)")
    other.add_argument("--param-wordlist", type=Path, metavar="FILE",
                       help="newline-delimited parameter names for hidden-parameter discovery (default: built-in list)")
    scan.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    scan.add_argument("-o", "--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR,
                      help=f"report directory (default: ./{DEFAULT_OUTPUT_DIR})")
    scan.add_argument("-v", "--verbose", action="count", default=0, help="-v info, -vv debug")
    scan.add_argument("--no-color", action="store_true", help="disable ANSI colour in the console summary")
    return parser


def _cmd_modules() -> int:
    modules = available_modules()
    if not modules:
        print("No scanner modules are implemented yet.")
        return EXIT_OK
    for name, cls in modules.items():
        print(f"{name:<16} {cls.description}")
    return EXIT_OK


def _err(message: str) -> None:
    print(f"wave: error: {message}", file=sys.stderr)


def _cmd_scan(args: argparse.Namespace) -> int:
    setup_logging(args.verbose)
    print(DISCLAIMER, file=sys.stderr)

    try:
        require_authorization(args.i_have_authorization)
    except AuthorizationError as exc:
        _err(str(exc))
        return EXIT_REFUSED

    try:
        scope = ScopePolicy(args.scope, allow_private=args.allow_private)
        for url in args.target:
            scope.check_url(url)
        if args.bac_control_url:
            scope.check_url(args.bac_control_url)
    except (ValueError, ScopeError) as exc:
        _err(f"scope check failed, nothing was scanned: {exc}")
        return EXIT_REFUSED

    try:
        sensitive_patterns = tuple(re.compile(p) for p in args.sensitive_pattern)
    except re.error as exc:
        _err(f"invalid --sensitive-pattern: {exc}")
        return EXIT_REFUSED

    try:
        subdomains = _read_wordlist(args.subdomain_wordlist)
        paths = _read_wordlist(args.path_wordlist)
        params = _read_wordlist(args.param_wordlist)
    except OSError as exc:
        _err(f"could not read wordlist: {exc}")
        return EXIT_REFUSED

    modules = available_modules()
    if args.modules:
        wanted = [m.strip() for m in args.modules.split(",") if m.strip()]
        unknown = [m for m in wanted if m not in modules]
        if unknown:
            _err(f"unknown or unimplemented module(s): {', '.join(unknown)}")
            return EXIT_REFUSED
        modules = {m: modules[m] for m in wanted}
    if not modules:
        _err("no scanner modules are implemented yet; nothing to run")
        return EXIT_REFUSED

    try:
        config = ScanConfig(
            scope=scope,
            rate_limit=args.rate,
            delay=args.delay,
            timeout=args.timeout,
            verify_tls=not args.insecure,
            proxy=args.proxy,
            headers=dict(args.header),
            cookies=args.cookie,
            output_dir=prepare_output_dir(args.output_dir),
            bac=BacOptions(
                sensitive_patterns=sensitive_patterns,
                second_headers=dict(args.second_header),
                second_cookies=args.second_cookie,
                control_url=args.bac_control_url,
            ),
            cmdi_delay=args.cmdi_delay,
            sqli_delay=args.sqli_delay,
            finder_workers=args.finder_workers,
            subdomain_wordlist=subdomains,
            path_wordlist=paths,
            param_wordlist=params,
        )
    except (ValueError, OSError) as exc:
        _err(str(exc))
        return EXIT_REFUSED

    findings: list[Finding] = []
    with HttpClient(config) as client:
        for name, module_cls in modules.items():
            module = module_cls(client)
            for url in args.target:
                log.info("running %s against %s", name, url)
                try:
                    findings.extend(module.run(Target(url=url), config))
                except (RequestFailed, ScopeError) as exc:
                    log.warning("%s aborted on %s: %s", name, url, exc)

    findings = deduplicate(findings)
    report = build_report(findings, targets=args.target, scope=scope.entries, modules=list(modules))
    json_path = write_json_report(report, config.output_dir)
    html_path = write_html_report(report, config.output_dir)

    console.print_report(report, force_no_color=args.no_color)
    print(f"\nJSON report: {json_path}\nHTML report: {html_path}")
    return EXIT_OK


def _stdio_is_tty() -> bool:
    """True only when both stdin and stdout are terminals (safe to prompt)."""
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (OSError, ValueError):
        return False


def main(argv: Sequence[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)

    # No subcommand on a terminal -> launch the interactive menu. With no
    # subcommand in a non-interactive context (pipe/CI/script), fall through to
    # argparse, which prints usage and exits non-zero; it never blocks on input.
    if not argv_list and _stdio_is_tty():
        from wavescan.interactive import run_interactive

        try:
            return run_interactive()
        except KeyboardInterrupt:
            _err("interrupted")
            return EXIT_ERROR

    args = build_parser().parse_args(argv_list)
    try:
        if args.command == "modules":
            return _cmd_modules()
        return _cmd_scan(args)
    except KeyboardInterrupt:
        _err("interrupted")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
