"""Native interactive menu, launched when ``wave-scanner`` is run with no
subcommand on a terminal (stdin and stdout both a TTY).

This is a thin front-end over the real CLI. Every scan it offers is assembled as
an ordinary ``wave-scanner scan ...`` argument list, printed verbatim so you can
see (and learn) the real command, and then executed through the *exact same*
parse-and-scan code path as the command line. No detection or scoping logic lives
here — it is all delegated to :mod:`wavescan.cli`.
"""

from __future__ import annotations

import os
import shlex
import sys
import time
from pathlib import Path

from wavescan import __version__
from wavescan.cli import _cmd_modules, _cmd_scan, build_parser
from wavescan.core.config import DEFAULT_OUTPUT_DIR

_ART = r"""   __        ___     __     __  _____
   \ \      / / \   \ \   / / | ____|
    \ \ /\ / / _ \   \ \ / /  |  _|
     \ V  V / ___ \   \ V /   | |___
      \_/\_/_/   \_\   \_/    |_____|"""


class _Palette:
    """ANSI colours, blank when colour is disabled."""

    def __init__(self, enabled: bool) -> None:
        self.BOLD = "\033[1m" if enabled else ""
        self.DIM = "\033[2m" if enabled else ""
        self.RESET = "\033[0m" if enabled else ""
        self.RED = "\033[31m" if enabled else ""
        self.GREEN = "\033[32m" if enabled else ""
        self.YELLOW = "\033[33m" if enabled else ""
        self.CYAN = "\033[36m" if enabled else ""


C = _Palette(sys.stdout.isatty() and "NO_COLOR" not in os.environ)


def _ask(label: str) -> str | None:
    """Prompt for a line. Returns ``None`` on EOF (Ctrl-D) so callers can cancel."""
    try:
        return input(label)
    except EOFError:
        print()
        return None


def _pause() -> None:
    try:
        input(f"\n{C.DIM}Press Enter to return to the menu...{C.RESET}")
    except EOFError:
        print()


def _clear() -> None:
    if sys.stdout.isatty():
        print("\033[H\033[2J", end="")


def _banner() -> None:
    _clear()
    print(f"{C.CYAN}{C.BOLD}{_ART}{C.RESET}\n")
    print(f"   {C.BOLD}Web Automation Vulnerability Explorer{C.RESET}")
    print(f"   {C.DIM}Evidence-based scanning — authorized testing only  ·  v{__version__}{C.RESET}")
    print(f"   {C.BOLD}by Sharan Kumar VR{C.RESET}   {C.CYAN}https://vulnhub.xyz{C.RESET}")
    print(f"   {C.DIM}github.com/sharan-sudoaccess{C.RESET}\n")


def _echo_command(scan_argv: list[str]) -> None:
    shown = " ".join(shlex.quote(a) for a in ["wave-scanner", *scan_argv])
    print(f"\n{C.DIM}Equivalent command:{C.RESET}\n  {shown}")


def _confirm_authorization() -> bool:
    print(f"\n{C.RED}{C.BOLD}===================== AUTHORIZED USE ONLY ====================={C.RESET}")
    print(f"{C.YELLOW}Scanning without the owner's written permission is illegal.{C.RESET}")
    print("Only continue if you have WRITTEN authorization for every target in scope.\n")
    ans = _ask(f"Type {C.BOLD}YES{C.RESET} to confirm authorization (anything else cancels): ")
    return ans is not None and ans.strip() == "YES"


def _execute_scan(scan_argv: list[str]) -> None:
    """Run a scan through the real CLI path: parse the argv, then call the same
    ``_cmd_scan`` the command line uses."""
    try:
        args = build_parser().parse_args(scan_argv)
    except SystemExit as exc:
        print(f"{C.RED}[!] could not build that scan (argument error, exit {exc.code}).{C.RESET}")
        return
    print(f"\n{C.CYAN}>> running...{C.RESET}\n")
    rc = _cmd_scan(args)
    print(f"\n{C.DIM}[exit {rc}]{C.RESET}  (0=done, 2=refused/bad usage, 3=runtime error)")


def _list_modules() -> None:
    _banner()
    print(f"{C.BOLD}== Available modules =={C.RESET}\n")
    _cmd_modules()
    _pause()


def _guided_scan() -> None:
    _banner()
    print(f"{C.BOLD}== Guided scan =={C.RESET}\n")

    target = _ask("Target URL (e.g. https://app.example.com/search?q=test): ")
    if target is None:
        return
    target = target.strip()
    if not target:
        print(f"{C.RED}[!] no target given.{C.RESET}")
        _pause()
        return
    if not target.startswith(("http://", "https://")):
        print(f"{C.RED}[!] target must start with http:// or https://{C.RESET}")
        _pause()
        return

    scope_raw = _ask("Scope allowlist (space-separated hosts/CIDRs, e.g. app.example.com *.example.com): ")
    if scope_raw is None:
        return
    scope_entries = scope_raw.split()
    if not scope_entries:
        print(f"{C.RED}[!] scope is required.{C.RESET}")
        _pause()
        return

    modules = _ask("Modules (comma-separated, blank = all; e.g. xss,sqli,paramfinder): ")
    if modules is None:
        return
    allow_private = _ask("Private/loopback target? allow it? (y/N): ")
    if allow_private is None:
        return
    cookie = _ask("Auth cookie for the primary session (blank = none, e.g. session=abc): ")
    if cookie is None:
        return

    scan_argv = ["scan", "-t", target]
    for entry in scope_entries:
        scan_argv += ["--scope", entry]
    if modules.strip():
        scan_argv += ["-m", modules.strip()]
    if allow_private.strip().lower().startswith("y"):
        scan_argv += ["--allow-private"]
    if cookie.strip():
        scan_argv += ["--cookie", cookie.strip()]

    _echo_command([*scan_argv, "--i-have-authorization"])
    if not _confirm_authorization():
        print(f"\n{C.YELLOW}Cancelled.{C.RESET}")
        _pause()
        return
    _execute_scan([*scan_argv, "--i-have-authorization"])
    _pause()


def _quick_scan() -> None:
    _banner()
    print(f"{C.BOLD}== Quick scan (all modules) =={C.RESET}\n")

    target = _ask("Target URL: ")
    if target is None:
        return
    target = target.strip()
    if not target:
        print(f"{C.RED}[!] no target given.{C.RESET}")
        _pause()
        return
    if not target.startswith(("http://", "https://")):
        print(f"{C.RED}[!] target must start with http:// or https://{C.RESET}")
        _pause()
        return

    scope_raw = _ask("Scope allowlist (space-separated): ")
    if scope_raw is None:
        return
    scope_entries = scope_raw.split()
    if not scope_entries:
        print(f"{C.RED}[!] scope is required.{C.RESET}")
        _pause()
        return

    scan_argv = ["scan", "-t", target]
    for entry in scope_entries:
        scan_argv += ["--scope", entry]

    _echo_command([*scan_argv, "--i-have-authorization"])
    if not _confirm_authorization():
        print(f"\n{C.YELLOW}Cancelled.{C.RESET}")
        _pause()
        return
    _execute_scan([*scan_argv, "--i-have-authorization"])
    _pause()


def _view_reports() -> None:
    _banner()
    outdir = Path(DEFAULT_OUTPUT_DIR)
    print(f"{C.BOLD}== Reports in {outdir} =={C.RESET}\n")
    if not outdir.is_dir():
        print(f"{C.DIM}No reports yet — run a scan first.{C.RESET}")
        _pause()
        return
    reports = sorted(
        [*outdir.glob("*.json"), *outdir.glob("*.html")],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not reports:
        print(f"{C.DIM}(empty){C.RESET}")
        _pause()
        return
    for path in reports[:20]:
        print(f"  {path.name}")

    latest_html = next((p for p in reports if p.suffix == ".html"), None)
    if latest_html is not None:
        print(f"\nLatest HTML report:\n  {C.GREEN}{latest_html}{C.RESET}")
        ans = _ask("Open it in your browser? (y/N): ")
        if ans is not None and ans.strip().lower().startswith("y"):
            import webbrowser

            webbrowser.open(latest_html.resolve().as_uri())
    _pause()


def _about() -> None:
    _banner()
    print(f"{C.BOLD}== About, author & safety =={C.RESET}\n")
    print(
        "WAVE reports a vulnerability only when it observes proof — a signature-matching\n"
        "difference from the target's baseline — never from a status code alone.\n\n"
        "Modules: xss, sqli, bac (IDOR), cmdi, finder, paramfinder, misconfig.\n"
        "Stubs (hidden, never faked): ssrf, nosqli.\n\n"
        "Every scan REQUIRES:\n"
        "  * --scope                 an allowlist of hosts/CIDRs you may touch\n"
        "  * --i-have-authorization  written permission to test them\n\n"
        "This menu only builds and runs a real wave-scanner command; for the full,\n"
        "documented interface run:  wave-scanner scan --help\n\n"
        "Author:  Sharan Kumar VR — offensive security researcher & bug hunter\n"
        "  Portfolio  https://vulnhub.xyz\n"
        "  GitHub     https://github.com/sharan-sudoaccess\n"
        "  Medium     https://medium.com/@sudoaccess\n"
        "  LinkedIn   https://www.linkedin.com/in/sharan-kvr\n\n"
        "Docs:  README.md  ·  docs/RESULTS.md  ·  docs/REVIEW.md"
    )
    _pause()


def _menu() -> None:
    print(f"   {C.GREEN}1{C.RESET}) List modules")
    print(f"   {C.GREEN}2{C.RESET}) Guided scan  (choose target, scope, modules)")
    print(f"   {C.GREEN}3{C.RESET}) Quick scan   (all modules)")
    print(f"   {C.GREEN}4{C.RESET}) View / open reports")
    print(f"   {C.GREEN}5{C.RESET}) About, author & safety")
    print(f"   {C.RED}0{C.RESET}) Quit\n")


def run_interactive() -> int:
    """Run the interactive menu loop. Always returns 0 on a clean quit."""
    actions = {
        "1": _list_modules,
        "2": _guided_scan,
        "3": _quick_scan,
        "4": _view_reports,
        "5": _about,
    }
    while True:
        _banner()
        _menu()
        choice = _ask("   Select: ")
        if choice is None or choice.strip() in ("0", "q", "Q"):
            print(f"\n{C.CYAN}Stay in scope. Bye.{C.RESET}")
            return 0
        action = actions.get(choice.strip())
        if action is None:
            print(f"{C.YELLOW}   invalid choice{C.RESET}")
            time.sleep(0.8)
            continue
        action()
