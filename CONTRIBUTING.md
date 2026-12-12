# Contributing to WAVE

Thanks for your interest. WAVE is a learning/portfolio project, but it tries to
hold itself to a real engineering bar: everything it reports must be backed by
evidence, and everything it claims must be backed by a test or a verified run.

## Ground rules (non-negotiable)

- **Authorized testing only.** Never add a feature whose purpose is to evade
  detection, hide traffic, or attack targets without authorization. WAVE refuses
  out-of-scope hosts and requires `--i-have-authorization` by design — don't
  weaken those gates.
- **No vendored third-party tools.** Don't copy source from other scanners.
  Dependencies are declared in `pyproject.toml` and credited in the README; ask
  before adding a new one.
- **Evidence over inference.** A finding must come from a baseline-vs-probe
  differential that matches the vulnerability signature — never a status code
  alone. If you can't write a test that proves a true positive *and* a test that
  proves a safe endpoint stays clean, the detection isn't ready.

## Running the checks

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'

ruff check wavescan tests      # lint
mypy wavescan                  # types
pytest -q tests                # full suite (~1 min; includes real timing tests)
pytest -q -m "not slow" tests  # fast subset
```

All three (ruff, mypy, pytest) must pass before a change lands. Tests run
entirely against a local in-process mock HTTP server — **no external host is
ever contacted by the test suite.**

## Adding a detection module

1. Create `wavescan/modules/<name>.py` with a class that subclasses
   `BaseModule` (see `wavescan/modules/base.py`). Use `testable_parameters()` and
   `inject_parameter()` so query and body inputs are handled consistently.
2. Capture a **baseline** first (`wavescan/core/baseline.py`), then probe, then
   report only on a signature-matching differential. Build findings with the
   `Finding` dataclass (`wavescan/core/evidence.py`) — include `evidence` and
   `reproduction_steps`; set a `confidence` and let the shared threshold decide
   "confirmed" vs "needs manual review".
3. Register the module in `wavescan/modules/__init__.py` (add it to the registry
   and to `_DISPLAY_ORDER`).
4. Add tests in `tests/test_<name>.py` covering at least one true positive and
   one safe endpoint that must **not** fire. Mark real-time-delay tests `@pytest.mark.slow`.
5. If it isn't implemented yet, ship a clean stub (like `ssrf`/`nosqli`) with
   `implemented = False` — never a fake entry in the menu.

## Scope and safety when testing manually

- Always pass `--scope` (an allowlist) and `--i-have-authorization`.
- Use `--allow-private` only for local labs you own.
- Keep probes benign: no destructive payloads, reverse shells, or data
  exfiltration. The command-injection module uses arithmetic/`sleep` probes only.

## Commits

Small, focused commits with clear messages. The repo's `commit-msg` hook strips
AI co-author trailers automatically.
