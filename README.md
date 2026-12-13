<div align="center">

# WAVE

### Web Automation Vulnerability Explorer

An evidence-based CLI web-application vulnerability scanner — for authorized security testing only.

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/badge/tests-129%20passing-brightgreen)
![Lint](https://img.shields.io/badge/lint-ruff-blue)
![Types](https://img.shields.io/badge/types-mypy-blue)
![Authorized use only](https://img.shields.io/badge/authorized%20use-only-red)

</div>

> **Evidence-based by design:** WAVE reports a vulnerability only when it observes
> proof — a signature-matching difference from the target's baseline — never from
> a status code alone.

## Features

- 🔎 **Evidence-based detection** — a finding needs observed proof, not a status code.
- 🧩 **Five detection modules** — XSS, SQLi, BAC/IDOR, command injection, misconfiguration.
- 🧭 **Attack-surface discovery** — a subdomain/endpoint finder and a hidden-parameter finder (reflection + bucketed response differential), both confirmation-gated so ignored inputs are not reported.
- 🛡️ **Safety first** — a scope allowlist and explicit `--i-have-authorization` are enforced on every scan.
- 📄 **JSON + HTML reports** — every finding carries a confidence score.
- 🧪 **129-test suite** — runs entirely against a local mock server, no external host contacted.
- 🧾 **No vendored tools** — no copied source; two well-known HTTP libraries only.

## Contents

- [Features](#features)
- [Status](#status)
- [Demo](#demo)
- [Install](#install)
- [Usage](#usage)
- [How it decides a finding](#how-it-decides-a-finding)
- [Authorized use](#authorized-use)
- [Limitations](#limitations)
- [Third-party credits and licenses](#third-party-credits-and-licenses)
- [Author](#author)
- [License](#license)

## Status

**Implemented and verified** against a controlled labeled target (see
[`docs/RESULTS.md`](docs/RESULTS.md)); live-internet accuracy not yet measured:

| Module | Class | Verified |
|--------|-------|----------|
| `xss` | Reflected & stored XSS | ✅ |
| `sqli` | SQL injection (boolean + time-based) | ✅ |
| `bac` | Broken Access Control / IDOR | ✅ |
| `cmdi` | OS command injection (benign probes) | ✅ |
| `misconfig` | Security misconfiguration | ✅ |
| `finder` | Subdomain & endpoint discovery | ✅ (utility) |
| `paramfinder` | Hidden-parameter discovery | ✅ (utility) |

**Stubs, not implemented** (clean placeholders, hidden from the menu, never
faked): `ssrf`, `nosqli`.

**Not production-grade.** No crawling, no DOM-XSS, no `UNION`/error-based SQLi
extraction, no login-flow handling, and the accuracy numbers are from controlled
targets, not the live internet. See [Limitations](#limitations). A full
adversarial self-review is in [`docs/REVIEW.md`](docs/REVIEW.md).

Backed by a **129-test** suite (`pytest`) that runs entirely against a local
in-process mock server — no external host is contacted by the tests. Lint
(`ruff`) and types (`mypy`) are clean.

## Demo

A real `wave-scanner` run detecting a confirmed OS command injection on a local lab target:

![WAVE scanning a local lab target and reporting a confirmed critical command-injection finding](https://raw.githubusercontent.com/sharan-sudoaccess/wave-scanner/master/docs/demo.gif)

Hidden-parameter discovery (`paramfinder`) against a local lab — a reflected
parameter confirmed and a behavioral one flagged for review, with no false
positive on the safe endpoint:

![WAVE paramfinder run discovering hidden callback and debug parameters on a local lab target](https://raw.githubusercontent.com/sharan-sudoaccess/wave-scanner/master/docs/paramfinder-demo.gif)

## Install

Requires **Python 3.11+** (developed and tested on 3.12).

Install from PyPI:

```bash
pip install wave-scanner
```

From source (for development):

```bash
git clone https://github.com/sharan-sudoaccess/wave-scanner.git && cd wave-scanner
python -m venv .venv && source .venv/bin/activate
pip install -e .            # or: pip install -r requirements.txt
```

This installs the `wave-scanner` command. You can also run it as `python -m wavescan`.

> **Quick install (optional):** instead of the three steps above you can run
> `./install.sh`, a small convenience script that does exactly the same thing —
> checks for Python 3.11+, creates `.venv`, and runs `pip install -e .`. It never
> uses `sudo` and touches nothing outside the project. The manual steps above
> remain the primary, supported path.

```bash
wave-scanner modules       # list the implemented modules
wave-scanner --help        # top-level help
wave-scanner scan --help   # all scan options
```

## Usage

`--scope` (an allowlist) and `--i-have-authorization` are **mandatory** on every
scan. These are the exact invocation patterns verified in
[`docs/RESULTS.md`](docs/RESULTS.md) (shown here against a placeholder host —
swap in a target you're authorized to test):

```bash
# 1) Reflected XSS in a query parameter
wave-scanner scan -t "https://target.example/search?q=test" \
  --scope target.example --i-have-authorization -m xss

# 2) Boolean / time-based SQL injection
wave-scanner scan -t "https://target.example/filter?category=Gifts" \
  --scope target.example --i-have-authorization -m sqli

# 3) IDOR / broken access control (two sessions + a sensitive-data signal)
wave-scanner scan -t "https://target.example/account?id=1001" \
  --scope target.example --i-have-authorization -m bac \
  --cookie "session=USER_A" \
  --second-cookie "session=USER_B" \
  --sensitive-pattern '[\w.+-]+@target\.example'

# 4) Discover hidden parameters an endpoint accepts (feeds the modules above)
wave-scanner scan -t "https://target.example/app" \
  --scope target.example --i-have-authorization -m paramfinder \
  --param-wordlist params.txt      # optional; a built-in list is used otherwise
```

Reports are written to `./wave-output/` (git-ignored) as timestamped JSON and
HTML, and a summary table is printed to the console. Exit codes: `0` completed,
`2` refused / bad usage (nothing was sent), `3` runtime error.

### Scope and safety flags

| Flag | Meaning |
|------|---------|
| `--scope ENTRY` | **Required, repeatable.** Allowlist: `example.com`, `*.example.com`, `10.0.0.5`, `10.0.0.0/24`. A bare host matches that host only — subdomains need a wildcard. Any request (including redirects) to a host not in scope is refused. |
| `--i-have-authorization` | **Required.** Confirms you have written permission to test every in-scope target. |
| `--allow-private` | Permit targets that resolve to private/loopback/link-local addresses (labs only). Without it, those are refused — including cloud metadata (`169.254.169.254`). |
| `--rate REQ/S`, `--delay SECONDS` | Throttle requests (the stricter wins). The limit is shared across every session a scan opens. |
| `--proxy URL` | Route through an intercepting proxy, e.g. `http://127.0.0.1:8080` for Burp. |

See `wave-scanner scan --help` for module-specific tuning (`--cmdi-delay`, `--sqli-delay`,
`--finder-workers`, wordlists, `--bac-control-url`, etc.).

### Interactive mode (optional)

Run `wave-scanner` with **no arguments** in a terminal and it launches a guided
menu: list modules, run a guided or quick scan, and view reports. A scan built in
the menu **prints the equivalent `wave-scanner scan …` command first**, then
requires a scope and a typed `YES` authorization before it runs — it adds no
behaviour of its own and reuses the exact same scan code path as the command line.
In a non-interactive context (pipe, CI, cron) `wave-scanner` with no arguments just
prints usage and exits non-zero, so it never blocks waiting for input.

`./start.sh` still works too — it is now a thin wrapper that simply launches
`wave-scanner`. The direct `wave-scanner scan …` commands above remain the primary,
documented interface.

![WAVE interactive helper menu and guided-scan flow, echoing the equivalent wave-scanner command](https://raw.githubusercontent.com/sharan-sudoaccess/wave-scanner/master/docs/start-demo.gif)

## How it decides a finding

WAVE is built on one idea: a finding must be a **difference from normal that
matches a vulnerability's signature**, confirmed before it is reported. Every
detection module first captures a *baseline* of the target's normal response —
its status, length, body, and timing. It then sends a crafted probe and compares
the response to that baseline: XSS is reported only when a random marker's bare
metacharacters survive **unencoded** in an executable HTML context; SQL injection
only when a true/false condition pair flips the page the way a real injection
would (or a conditional `SLEEP` measurably delays it), never from an error
string; command injection only when a benign server-side calculation appears in
the output or a `sleep` creates a timing differential; and IDOR/BAC only when a
**less-privileged second session** retrieves the same sensitive, object-specific
data the authorized one did. Each finding carries a confidence in `[0, 1]`;
anything below `0.7` is reported as *needs manual review* rather than asserted.
This is why v1's bug — "any HTTP 200 is an IDOR" — is structurally impossible
here, and there are regression tests that prove a plain 200 does not fire.

## Authorized use

**Scanning systems without the owner's explicit permission is illegal in most
jurisdictions.** Use WAVE **only** against targets you own or have **written
authorization** to test, and only within the scope of that authorization.

WAVE enforces this in the tool itself:

- **`--scope` is required** — an allowlist of hosts/CIDRs. Any request to a host
  not in scope is refused, including redirects to an out-of-scope host.
- **`--i-have-authorization` is required** — the scan will not run without it,
  and it prints the authorized-use disclaimer on every run.
- Private/loopback/link-local targets (including the cloud metadata address) are
  refused unless you explicitly pass `--allow-private` for a lab you own.
- Probes are **benign** by default: no destructive payloads, reverse shells, or
  data exfiltration.

The authors accept no liability for misuse. You are solely responsible for how
you use this tool.

## Limitations

This is a focused educational tool. It is **not production-grade**, and in
particular:

- **Accuracy is from controlled targets.** The result in
  [`docs/RESULTS.md`](docs/RESULTS.md) — no false positives or false negatives
  across the controlled scenarios — means the detection logic is correct *on the
  cases it was designed for*. It is **not** a measure of real-world
  precision/recall on arbitrary live sites, which is not yet measured.
- **No crawling.** You point it at specific URLs (with their parameters); it does
  not spider a site or parse forms to discover inputs automatically.
- **XSS** confirms *reflection in an executable context*, not actual script
  execution in a browser, and does not cover DOM-based XSS (it inspects server
  responses, not client-side JS). The context classifier is a heuristic, not a
  full HTML parser. Stored detection only checks same-URL persistence.
- **SQLi** does boolean and time-based detection only — no `UNION`/error-based
  extraction, no data dumping, no DBMS fingerprinting.
- **Command injection** uses benign `sleep`/arithmetic probes. The Windows `ping`
  delay payload will stall (until timeout) if sent to a *nix host; the `sleep`
  payloads are tried first.
- **BAC/IDOR** needs operator-supplied credentials and a sensitive-data regex;
  detection quality depends on that regex. It tests horizontal IDOR with a second
  supplied session rather than enumerating object IDs on its own.
- **Scope/DNS.** The scope check and the actual connection perform separate DNS
  lookups, so a hostile resolver could in principle answer differently the second
  time (DNS rebinding). Mitigated in practice because targets are, by definition,
  systems you are authorized to test.
- **No authentication handling** beyond static cookies/headers — no login flows,
  CSRF-token refresh, or session renewal.
- Findings are **signals for a human to verify**, not proof of exploitability.
  Always confirm manually before reporting to a third party.

## Third-party credits and licenses

**WAVE vendors no third-party security tools and copies no one else's source.**
It integrates no external scanner. Its only runtime dependencies are two
well-known HTTP libraries, used as libraries and credited here:

| Dependency | Purpose | License |
|------------|---------|---------|
| [`requests`](https://pypi.org/project/requests/) | HTTP client | Apache-2.0 |
| [`urllib3`](https://pypi.org/project/urllib3/) | HTTP transport / retries | MIT |

Development-only tools (not shipped at runtime): [`pytest`](https://pypi.org/project/pytest/)
(MIT), [`ruff`](https://pypi.org/project/ruff/) (MIT), [`mypy`](https://pypi.org/project/mypy/) (MIT).

## Author

**Sharan Kumar VR** — offensive security researcher & bug hunter
- Portfolio: https://vulnhub.xyz
- GitHub: https://github.com/sharan-sudoaccess
- Medium: https://medium.com/@sudoaccess
- LinkedIn: https://www.linkedin.com/in/sharan-kvr

## License

MIT © Sharan Kumar VR — see [`LICENSE`](LICENSE).

## Changelog

Release history: see [`CHANGELOG.md`](CHANGELOG.md).
