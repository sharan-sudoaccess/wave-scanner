# WAVE v2 — Final Review

Adversarial review of the codebase against the standard a senior security
engineer or conference reviewer would apply. Every claim below was produced by
running the tool, not by reading it. Fixes made during the review are noted
inline and were applied to the code (not to the tests).

Environment: Python 3.12.3, Linux. Clean virtualenv built from `pyproject.toml`.

---

## Phase 1 — Build, tests, lint, types, CLI

| Check | Result |
|-------|--------|
| Clean-venv install (`pip install -e .`) | **Pass.** Resolves `requests` 2.34.2, `urllib3` 2.8.0. `wave` entrypoint and `python -m wavescan` both work. |
| Full test suite (`pytest`) | **122 passed**, 0 failed, 0 warnings, ~56 s. |
| Fast subset (`pytest -m "not slow"`) | **119 passed, 3 deselected**, ~32 s. |
| Lint (`ruff`, strict select `E,F,I,UP,B,SIM,C4,ISC,RUF,FURB,PYI`) | **Clean** after fixes (34 + 18 findings fixed; see below). |
| Types (`mypy wavescan`) | **Success: no issues in 26 source files** after fixes. |
| `wave --help`, `wave scan --help` | Correct usage, grouped options. |
| Bad/missing args, unknown command, bad regex | Exit code **2**, clear error, no traceback. |
| README commands run | `wave modules`, `pip install -e .[dev]`, `pytest`, `pytest -m "not slow"` all verified. Scan examples use `...` placeholders + reserved domains (illustrative). |

**Lint/type fixes applied (not silenced):**
- `datetime.timezone.utc` → `datetime.UTC`; `re.I` → `re.IGNORECASE`; redundant `int(round(x))` → `round(x)`.
- `class Severity(str, Enum)` → `StrEnum`; `try/except LookupError: pass` → `contextlib.suppress`.
- `__enter__` return types → `Self`.
- Implicit string concatenations in finding lists parenthesised (guards against a dropped comma).
- Two real **type** bugs fixed: `location` typed `str` instead of `Literal["query","data"]` in XSS; finder fetch results typed `object` instead of `HttpResponse | None`.
- Module run/display order decoupled from import order so imports can be sorted without changing behaviour.

---

## Phase 2 — Accuracy (truth table)

A labelled mock server (`known-vulnerable` + `known-safe` endpoints) was built
and each module run against it. "fired" = the module produced ≥1 finding.

```
module    endpoint                  truth result tag classes
xss       /xss-reflect?q=hi         VULN  fired  TP  xss-reflected
xss       /xss-attr?q=hi            VULN  fired  TP  xss-reflected
xss       /xss-encoded?q=hi         safe  -----  TN
xss       /xss-static?q=hi          safe  -----  TN
sqli      /sqli-bool?q=alice        VULN  fired  TP  sql-injection
sqli      /sqli-time?q=1            VULN  fired  TP  sql-injection
sqli      /sqli-safe?q=alice        safe  -----  TN
sqli      /sqli-static?q=1          safe  -----  TN
cmdi      /cmdi-vuln?host=x         VULN  fired  TP  command-injection
cmdi      /cmdi-echo-sleep?host=x   safe  -----  TN   (echoes 'sleep N' but never delays)
cmdi      /cmdi-safe?host=x         safe  -----  TN
misconfig /  (missing hdrs+.git)    VULN  fired  TP  security-misconfiguration
misconfig / (clean site)            safe  -----  TN
bac       /bac-missing?id=1001      VULN  fired  TP  broken-access-control
bac       /bac-proper?id=1001       safe  -----  TN
bac       /bac-plain?id=1001        safe  -----  TN   (plain 200, no sensitive data)
```

| Module | TP | FP | FN | TN | Precision | Recall |
|--------|----|----|----|----|-----------|--------|
| xss | 2 | 0 | 0 | 2 | 1.00 | 1.00 |
| sqli | 2 | 0 | 0 | 2 | 1.00 | 1.00 |
| bac | 1 | 0 | 0 | 2 | 1.00 | 1.00 |
| cmdi | 1 | 0 | 0 | 2 | 1.00 | 1.00 |
| misconfig | 1 | 0 | 0 | 2 | 1.00 | 1.00 |

**Honesty caveat (important):** these numbers are against a *small, synthetic
test set I designed*. They validate that the detection logic behaves as intended
on the cases it was built for; they are **not** evidence of real-world precision
or recall, which would require a corpus like OWASP Benchmark / a labelled live
app. Treat 1.00/1.00 as "the logic does what it claims on controlled inputs,"
nothing more.

**One investigated "false positive" (root cause).** On the first pass, misconfig
fired on a `/secure` endpoint I had labelled safe. Root cause: the sensitive-file
probes are *site-absolute* (`/.git/config`), and that site genuinely exposed
`.git/config`, so the finding was **correct** and my label was wrong. Re-tested
against a genuinely clean site (all headers, `.git` → 404): **0 findings.** No
detection change was needed.

**Required checks:**
- Plain HTTP 200 → **0** IDOR/BAC findings. ✔
- Reflected-but-HTML-encoded payload → **no** XSS finding. ✔
- Payload echoing `sleep N` without delaying → **no** time-based cmdi finding. ✔
- **Determinism:** two identical runs produced identical finding identities
  (`WAVE-…` ids). Note: payload/evidence *text* is randomised per run by design
  (random markers/operands); the finding *identity* (class+method+endpoint+param)
  is stable, which is what dedup and report diffing rely on. ✔

**False negatives:** none on this set. Known false-negative *classes* (out of
scope by design, documented in the README) are listed under Remaining Risks.

---

## Phase 3 — Safety / authorization (adversarial)

| Attack | Result |
|--------|--------|
| Scan host not in `--scope` | Refused, exit 2, **zero** requests sent. |
| Scan loopback/private without `--allow-private` | Refused (also blocks `169.254.169.254` metadata, IPv4-mapped loopback). |
| Run without `--i-have-authorization` | Refused, exit 2. |
| Malformed URLs (`http://`, `ftp://x/`, `not a url`) | Refused at scope pre-flight, exit 2, no traceback. |
| 302 redirect to out-of-scope host | **Not followed**; target host never resolved; `blocked_redirect` recorded. |
| 20 MB response body | **Capped at 5,242,880 bytes** (`truncated=True`); WAVE stops reading and closes. |
| Server that never responds | Read timeout → request fails → module logs a warning and the scan completes. **No hang, no traceback.** |
| Default output location | Written to `./wave-output/` (git-ignored); writing inside the `wavescan/` package is refused. Nothing scan-related is git-tracked. |

No safety check could be bypassed.

---

## Phase 4 — Attribution and licensing

- **No vendored third-party code.** Grepping the repo for `xsstrike`, `commix`,
  `sqlmap`, `nikto`, `nuclei`, `metasploit`, `gobuster`, `dirb`, `wfuzz`, `burp`
  returns **only prose references** (README "not a replacement for…", the Burp
  proxy hint). Nothing is renamed or re-bannered.
- `LICENSE` is MIT and matches the README's claim. Copyright holder set to
  `Sharan Kumar VR` (from the repo's git identity — change if you prefer a handle).
- Both dependencies are listed with licenses: `requests` (Apache-2.0),
  `urllib3` (MIT).

---

## Phase 5 — Hygiene and secrets

- **Git history secret scan:** the repo had no prior history (fresh `git init`),
  so there is nothing historical to leak. The initial commit was scanned by grep
  for keys/tokens/passwords/private-keys — **none**. (All `secret`/`token`
  matches are the stdlib `secrets` module, random-marker generation, README
  placeholders like `session=abc123`, or prose.) No `gitleaks` binary was
  available; grep patterns used instead.
- **No real targets hardcoded.** Only RFC 2606/6761 reserved names
  (`example.com`, `corp.test`, `test.local`) and private/documentation IPs
  (`127.0.0.1`, `10.0.0.0/24`, `169.254.169.254`, `93.184.216.34`) appear, all in
  scope/unit tests. No lab hostnames from real testing.
- `.gitignore` covers `__pycache__`, `*.py[cod]`, `*.egg-info`, venvs,
  `.pytest_cache`/`.mypy_cache`/`.ruff_cache`, `wave-output/`, `.output/`.
  `*.db` and `logs/` are **not** currently listed (the tool writes neither; added
  as defence-in-depth would be reasonable — see risks).
- **Repo size:** git tracks **46 files** (source/tests/docs only). The 5 MB
  `.mypy_cache` and 34 MB `.venv` on disk are git-ignored and not tracked.

---

## Phase 6 — Documentation honesty

- README accurately states what each module does and **how it confirms**, marks
  `ssrf`/`nosqli` as not implemented, and carries the authorized-use disclaimer.
- Every claimed module exists, is registered, and has tests.
- README **Limitations** section lists the known false-negative classes (DOM XSS,
  `UNION`/error-based SQLi, no crawling, same-URL-only stored XSS, operator-
  dependent BAC) consistent with Phase 2.
- The install steps in the README are the ones verified in Phase 1.

---

## Phase 7 — Code quality

Clean: **no** bare `except`, **no** `print()` in library code (only the CLI
layer; `console.py` writes to an injected stream), **no** commented-out code,
**no** bare `TODO` (the two stub modules say "not yet implemented"). Type hints
and docstrings throughout; `logging` via a `wave.*` logger that never emits
bodies, cookies or auth headers.

**Top 5 issues I did *not* fix, and why:**

1. **Private helper methods are partially untyped** (`sqli`/`cmdi`/`bac` take
   `target, location, name, base, baseline, opts` without annotations on every
   param). `mypy` passes at normal strictness via inference, but `--strict`
   would flag them. Left as-is to avoid a large low-value diff; worth doing
   before calling the code "typed throughout."
2. **No full-CLI integration test.** `test_cli.py` drives `cli.main` with a stub
   module; the real detection modules are tested directly, and the end-to-end
   pipeline (argparse → scan → JSON/HTML/console) is only verified manually.
   A subprocess-level smoke test would close this.
3. **Windows `ping` time-payload hangs on a *nix target** until the request
   timeout (`ping -n` has no count on Linux). Benign (bounded by timeout, non-
   destructive) and the `sleep` payloads are tried first, but it wastes a
   timeout. Fixing cleanly needs OS fingerprinting, which added complexity I
   judged not worth it.
4. **Similarity is bounded to the first 20 KB** of each body (`core/compare.py`)
   for speed. Pages that differ only after 20 KB could be misjudged by the BAC
   and SQLi differentials. A streaming/shingned comparison would be more robust.
5. **HTML report CSS is a large inline string literal.** Correct for the "single
   self-contained file" requirement, but not pleasant to maintain. A templating
   step or a build-time inlined asset would be cleaner.

---

## Remaining risks (ranked)

1. **Synthetic accuracy only.** 1.00/1.00 is against my own mock. Real-world
   precision/recall is unmeasured. *Highest-impact caveat for a reviewer.*
2. **DNS rebinding.** Scope check and the actual socket connect do separate DNS
   lookups; a hostile resolver could answer differently the second time.
   Mitigated in practice (targets are authorized) and documented.
3. **Detection gaps (false negatives).** DOM-based XSS, `UNION`/error-based
   SQLi, SSRF, NoSQLi (stubs), and anything requiring crawling or login flows
   are out of scope. A reader must not treat a clean WAVE run as "no vulns."
4. **BAC quality depends on the operator's `--sensitive-pattern`.** A loose
   pattern yields manual-review noise; a missing/overtight one yields misses.
5. **Operational:** no `*.db`/`logs/` in `.gitignore` yet (tool writes neither),
   and the time-based tests make real `sleep` calls (marked `slow`).

---

## Final verdict

- **Production-ready:** none of it, and the README says so. This is a focused,
  evidence-based learning scanner, not a replacement for Burp/ZAP/sqlmap/Nuclei.
- **Portfolio-ready (with caveats):** the **core design and safety model**
  (scope enforcement, authorization gate, rate limiting, redirect safety, body
  cap, the evidence-first `Finding` model, two-session BAC, context-aware XSS,
  differential SQLi/cmdi, safe escaped reports) is clean, tested, lint/type
  clean, and honestly documented. Present it as "an accuracy-first scanner that
  refuses to guess," with the Phase 2 caveat stated plainly.
- **Not ready / needs work before claiming more:** real-corpus accuracy
  measurement, full-pipeline integration tests, and full typing of private
  helpers. The two stubs must stay clearly marked as unimplemented.
