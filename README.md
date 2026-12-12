# WAVE v2 — Web Automation Vulnerability Explorer

An evidence-based command-line web-application vulnerability scanner, written in
Python for **authorized security testing only**.

WAVE is built around one principle: **every finding must be backed by evidence
that was actually observed**, not inferred from a status code. Each module
establishes a baseline, sends a probe, and reports a vulnerability only when the
response differs from that baseline in a way that matches the vulnerability's
signature — and it says so, with the exact proof and reproduction steps.

> This is a learning/portfolio project by an offensive-security student. It is
> deliberately honest about what it does and does **not** do — see
> [Limitations](#limitations). It is not a replacement for mature tools like
> Burp Suite, OWASP ZAP, sqlmap or Nuclei.

## Attribution and external tools

**WAVE vendors no third-party security tools and copies no one else's source.**
It integrates no external scanner. Its only runtime dependencies are two
well-known HTTP libraries, used as libraries and credited here:

| Dependency | Purpose | License |
|------------|---------|---------|
| [`requests`](https://pypi.org/project/requests/) | HTTP client | Apache-2.0 |
| [`urllib3`](https://pypi.org/project/urllib3/) | HTTP transport / retries | MIT |

WAVE itself is MIT-licensed (see [`LICENSE`](LICENSE)).

## What it detects

| Module | Class | How it confirms (never on status code alone) |
|--------|-------|-----------------------------------------------|
| `xss` | Reflected & stored XSS | Injects a random marker + bare metacharacters, finds the exact reflection, classifies its HTML context, and reports only when a context-breaking character survives **unencoded**. |
| `sqli` | SQL injection | Boolean differential (`AND 1=1` vs `AND 1=2`, true≈baseline & false≠true, relative to page noise) and time-based `SLEEP`/`pg_sleep`/`WAITFOR` differential. No error-string matching. |
| `bac` | Broken Access Control / IDOR | Two sessions (authorized vs. a second user **or** unauthenticated). Reports only when the less-privileged session retrieves the **same object-specific data** a configurable `--sensitive-pattern` identifies. |
| `cmdi` | OS command injection | Server-side **arithmetic** output (`$((p*q))` → the computed product) and a two-delay **timing differential** (`sleep`). Benign probes only. |
| `finder` | Subdomain & endpoint discovery | Subdomains confirmed by DNS resolution **through the scope policy**; endpoints confirmed against a **soft-404 baseline**. Concurrent, deduplicated. |
| `misconfig` | Security misconfiguration | Missing/weak security headers, insecure cookies, permissive CORS, directory listing, and exposed files (`.git/config`, `.env`, …) confirmed by **content signature**, not a 200. |

Planned but **not implemented** (clean stubs, hidden from the menu, never faked):
`ssrf`, `nosqli`.

## Install

Requires **Python 3.11+**.

```bash
git clone <your-repo-url> wave && cd wave
python -m venv .venv && source .venv/bin/activate
pip install -e .            # or: pip install -r requirements.txt
```

This installs the `wave` command. You can also run it as `python -m wavescan`.

## Usage

```bash
# List the implemented modules
wave modules

# Scan a single target. --scope and --i-have-authorization are mandatory.
wave scan \
  -t "https://app.example.com/search?q=test" \
  --scope example.com --scope "*.example.com" \
  --i-have-authorization
```

Reports are written to `./wave-output/` (git-ignored) as timestamped JSON and
HTML files, and a coloured summary table is printed to the console.

### Scope and safety flags (required / important)

| Flag | Meaning |
|------|---------|
| `--scope ENTRY` | **Required, repeatable.** Allowlist: `example.com`, `*.example.com`, `10.0.0.5`, `10.0.0.0/24`. A bare host matches that host only — subdomains need a wildcard. Any request (including redirects) to a host not in scope is refused. |
| `--i-have-authorization` | **Required.** Confirms you have written permission to test every in-scope target. |
| `--allow-private` | Permit targets that resolve to private/loopback/link-local addresses (labs only). Without it, those are refused — including cloud metadata (`169.254.169.254`). |
| `--rate REQ/S`, `--delay SECONDS` | Throttle requests (the stricter wins). The limit is shared across every session a scan opens. |
| `--proxy URL` | Route through an intercepting proxy, e.g. `http://127.0.0.1:8080` for Burp. |

### Module-specific options

```bash
# Pick modules
wave scan ... -m xss,sqli,misconfig

# Authenticated scan (primary session)
wave scan ... --cookie 'session=abc123' --header 'Authorization: Bearer <token>'

# Broken Access Control — needs a sensitive-data signal to run at all
wave scan ... \
  --sensitive-pattern '[\w.+-]+@example\.com' \
  --second-cookie 'session=other-user'        # omit for an unauthenticated test
  # --bac-control-url https://app.example.com/ # optional: excludes boilerplate

# Tuning
wave scan ... --cmdi-delay 5 --sqli-delay 5 --finder-workers 10 \
             --path-wordlist paths.txt --subdomain-wordlist subs.txt
```

Exit codes: `0` scan completed, `2` refused / bad usage (nothing was sent),
`3` runtime error.

## How accuracy is enforced

- **Baseline first.** Every detection module captures the normal response
  (status, length, body, timing) before probing.
- **Differential, not absolute.** A finding requires the probe response to
  differ from the baseline in a way that matches the vulnerability — never a
  status code by itself. (v1's bug — "any HTTP 200 is an IDOR" — is structurally
  impossible here; the BAC module requires matching sensitive content across two
  sessions, and there are regression tests that prove a plain 200 does not fire.)
- **Confidence + manual review.** Each finding carries a confidence in `[0, 1]`.
  Below `0.7` it is reported as *needs manual review* rather than asserted.
- **Deduplication.** Findings are keyed by (class, method, endpoint, parameter),
  so ten payloads hitting one bug collapse into a single finding with a stable id.
- **Safe reports.** The HTML report escapes every captured value, so an XSS
  payload in a finding can never execute when the report is opened.

## Development

```bash
pip install -e '.[dev]'
pytest                 # full suite (includes real time-delay tests, ~1 min)
pytest -m "not slow"   # fast subset (skips the timing tests)
```

Tests run entirely against a local in-process mock HTTP server — **no external
network target is ever contacted.**

Project layout:

```
wavescan/
  core/        http client, config, scope enforcement, logging, evidence model, baseline, compare
  modules/     one scanner per vuln class (subclasses of BaseModule) + registry
  reporting/   JSON, HTML and console report generators
  cli.py       argparse entrypoint
tests/         pytest suite + mock HTTP server
```

## Limitations

This is a focused educational tool. It is **not production-grade**, and in
particular:

- **Authorized use only.** WAVE has no feature to hide traffic or evade
  detection, and makes no attempt to be stealthy or fast at scale.
- **No crawling.** You point it at specific URLs (with their parameters); it
  does not spider a site or parse forms to discover inputs automatically.
- **XSS** confirms *reflection in an executable context*, not actual script
  execution in a browser. It does not cover DOM-based XSS (it inspects server
  responses, not client-side JS). The context classifier is a heuristic, not a
  full HTML parser. Stored detection only checks same-URL persistence.
- **SQLi** does boolean and time-based detection only — no `UNION`/error-based
  extraction, and it does not dump data or fingerprint the DBMS.
- **Command injection** uses benign `sleep`/arithmetic probes. The Windows
  `ping` delay payload will stall (until timeout) if sent to a *nix host; the
  `sleep` payloads are tried first.
- **BAC/IDOR** needs operator-supplied credentials and a sensitive-data regex;
  detection quality depends on that regex. It does not enumerate object IDs on
  its own — horizontal IDOR is tested with a second supplied session.
- **Scope/DNS.** The scope check and the actual connection perform separate DNS
  lookups, so a hostile resolver could in principle answer differently the
  second time (DNS rebinding). Mitigated in practice because targets are, by
  definition, systems you are authorized to test.
- **No authentication handling** beyond static cookies/headers — no login flows,
  CSRF-token refresh, or session renewal.
- Findings are **signals for a human to verify**, not proof of exploitability.
  Always confirm manually before reporting to a third party.

## Authorized-use disclaimer

Scanning systems without the owner's explicit permission is illegal in most
jurisdictions. Use WAVE **only** against targets you own or have **written
authorization** to test, and only within the scope of that authorization. The
authors accept no liability for misuse. You are solely responsible for how you
use this tool.
