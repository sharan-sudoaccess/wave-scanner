# WAVE — Detection Results

**Date:** 2026-12-12  ·  **WAVE commit:** `2c8397a`  ·  **Python:** 3.12.3

Each row is a **real run of the `wave-scanner` CLI** (not a unit test) against a labeled
target, captured from the JSON report it produced. Every module was run twice:
once against a deliberately vulnerable endpoint and once against a paired *safe*
endpoint, so false positives are measured, not assumed.

## What these targets are (read this first)

These numbers were produced against a **local labeled server** that reproduces
the exact vulnerable and safe behaviors WAVE's test suite is built around
(reflected-vs-encoded XSS, boolean SQL injection vs a parameterized query, a
shell that executes vs one that only echoes, a missing-authorization endpoint vs
a proper one, and a header-less site with an exposed `.git/config` vs a hardened
site). They are **controlled targets**, so they measure whether the detection
*logic* is correct and free of false positives on the cases it was designed for.

They do **not** prove real-world precision/recall on the live internet — that
would require a labeled corpus such as the OWASP Benchmark or a set of live
PortSwigger Web Security Academy labs. A reproduction procedure for the
PortSwigger labs is given at the end; those runs require you to launch each
(ephemeral) lab and supply the session cookies yourself, so they are not baked
into this repo.

## Results

| Module | Scenario | Expected | WAVE result | Confidence | Severity | FP on paired safe endpoint |
|--------|----------|----------|-------------|-----------|----------|----------------------------|
| `xss` | Reflected XSS, HTML-text context, unencoded | vulnerable | ✅ detected | 0.90 | high | none — encoded reflection → 0 findings |
| `sqli` | Boolean-based blind SQLi (conditional responses) | vulnerable | ✅ detected | 0.90 | critical | none — parameterized literal → 0 findings |
| `cmdi` | OS command injection (benign arithmetic + sleep) | vulnerable | ✅ detected | 0.95 | critical | none — echo-only reflection → 0 findings |
| `bac` | IDOR / missing authentication (two sessions) | vulnerable | ✅ detected | 0.95 | critical | none — proper authz (401/403) → 0 findings |
| `misconfig` | Missing security headers + exposed `.git/config` | vulnerable | ✅ detected (2 findings) | 0.90 | high | none — hardened site → 0 findings |

### Scoreboard

| Metric | Value |
|--------|-------|
| Implemented detection modules measured | 5 |
| True positives (vulnerable detected) | 5 / 5 |
| False negatives (vulnerable missed) | 0 |
| False positives (safe endpoint flagged) | 0 |
| True negatives (safe endpoint clean) | 5 / 5 |
| **Result** | **No false positives or false negatives across the 5 controlled scenarios** |

No safe endpoint was flagged and no vulnerable endpoint was missed. See the
caveat above for exactly what this does and does not prove.

All confirmed findings carry a confidence ≥ 0.90; WAVE marks anything below 0.70
as *needs manual review* rather than asserting it. The regression suite
(`pytest`, 129 tests) exercises the same vulnerable/safe pairs plus the specific
v1 false-positive traps (a plain HTTP 200 is never an IDOR; an HTML-encoded
reflection is never XSS; an echoed `sleep` that never delays is never command
injection).

## Hidden-parameter discovery (`paramfinder`)

**Date:** 2026-12-13  ·  **WAVE commit:** `60af384`  ·  **Python:** 3.12.3

`paramfinder` is a discovery *utility*, not a detection module, so it is measured
separately. The run below is a **real `wave-scanner` CLI run** against a local lab
with two endpoints: `/api`, which quietly accepts two undocumented parameters, and
`/status`, which ignores every parameter. The lab source is given below so the run
can be repeated.

| Endpoint | Hidden parameter | Signal | WAVE result | Confidence | Status |
|----------|------------------|--------|-------------|-----------|--------|
| `/api` | `callback` | value reflected in the response | ✅ found (`reflected-parameter`) | 0.85 | confirmed |
| `/api` | `debug` | changes the response body; value **not** reflected | ✅ found (`behavioral-parameter`) | 0.65 | needs manual review |
| `/status` | — (ignores every parameter) | — | ✅ nothing reported | — | no false positive |

Exact evidence, copied from the JSON report WAVE produced:

> Hidden parameter 'callback' is not in the original request, but when supplied in
> the query string its value is reflected in the response (token 'wvp0b2f19c7e8'
> echoed back) — a candidate injection sink worth testing with the xss/sqli modules.

> Hidden parameter 'debug' is not in the original request, but supplying it in the
> query string changes the response (response length 12 -> 828 bytes) consistently
> across two different values, while random control parameters did not — the app
> processes this parameter.

The reflected parameter is asserted (0.85); the body-only behavioral parameter is
deliberately reported as *needs manual review* (0.65 < 0.70), not asserted as
certain. The safe endpoint — and the random control parameters `paramfinder` sends
to calibrate its noise band — produced **no findings**, so a parameter is reported
only on observed proof, never guessed. This mirrors the 7 `paramfinder` unit tests
(`tests/test_paramfinder.py`): reflected, behavioral length/status, dynamic-page
survival, zero-false-positive, and existing-parameter skipping.

### Reproduce this run

Save as `lab.py`, run `python3 lab.py`, note the printed port, then scan both paths:

```python
# lab.py — a local labeled target for paramfinder (standard library only)
import http.server
from urllib.parse import urlsplit, parse_qs

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        p = urlsplit(self.path); q = parse_qs(p.query, keep_blank_values=True)
        if p.path == "/api":
            body = '{"items":[]}'
            cb = q.get("callback", [""])[0]
            if cb:
                body = '/**/%s({"items":[]})' % cb           # reflects the value
            if q.get("debug", [""])[0]:
                body += " <!-- DEBUG " + "x" * 800 + " -->"  # changes the body only
        elif p.path == "/status":
            body = '{"status":"ok"}'                         # ignores all params
        else:
            self.send_error(404); return
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
print("lab on http://127.0.0.1:%d" % srv.server_address[1], flush=True)
srv.serve_forever()
```

```bash
# vulnerable endpoint -> finds callback (reflected) and debug (behavioral)
wave-scanner scan -t "http://127.0.0.1:PORT/api" \
  --scope 127.0.0.1 --allow-private --i-have-authorization -m paramfinder

# safe endpoint -> no findings (no false positive)
wave-scanner scan -t "http://127.0.0.1:PORT/status" \
  --scope 127.0.0.1 --allow-private --i-have-authorization -m paramfinder
```

## Reproducing against PortSwigger Web Security Academy

These labs are live, per-account, and ephemeral, so you must run them yourself.
Launch the lab, copy its `https://<id>.web-security-academy.net` URL, and (for the
access-control labs) copy your authenticated `session` cookie from the browser.

| Module | Suggested lab |
|--------|---------------|
| `xss` | *Reflected XSS into HTML context with nothing encoded* |
| `sqli` | *Blind SQL injection with conditional responses* (and/or *SQLi in WHERE clause allowing retrieval of hidden data*) |
| `cmdi` | *OS command injection, simple case* |
| `bac` | *Insecure direct object references* / *User ID controlled by request parameter* |
| `misconfig` | *Information disclosure* category (e.g. exposed version-control / backup files); plus header checks against any target |

Example invocations (replace the host with your launched lab, keep everything
in scope):

```bash
# Reflected XSS
wave-scanner scan -t "https://LAB.web-security-academy.net/?search=test" \
  --scope LAB.web-security-academy.net --i-have-authorization -m xss

# Boolean SQL injection
wave-scanner scan -t "https://LAB.web-security-academy.net/filter?category=Gifts" \
  --scope LAB.web-security-academy.net --i-have-authorization -m sqli

# IDOR (needs your authenticated session cookie)
wave-scanner scan -t "https://LAB.web-security-academy.net/my-account?id=wiener" \
  --scope LAB.web-security-academy.net --i-have-authorization -m bac \
  --cookie "session=YOUR_SESSION" --sensitive-pattern 'Your API Key is [0-9a-zA-Z]+'
```

If a lab is missed, record it here honestly with the reason — a missed lab is
more useful to a reviewer than a hidden one.
