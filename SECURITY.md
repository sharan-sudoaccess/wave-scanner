# Security Policy

WAVE is a security-testing tool, so we take issues in the tool itself seriously —
especially anything that could cause it to send traffic to an out-of-scope host,
bypass its authorization gate, or behave unsafely against a target.

## Reporting a vulnerability

Please report security issues **privately** rather than opening a public issue.

- **Email:** tnpeople4@gmail.com

Include, where you can:

- a description of the issue and why it matters,
- steps to reproduce (a minimal command or input),
- the WAVE version / commit and your Python version,
- the impact you observed (e.g. a request sent outside `--scope`).

You can expect an acknowledgement within a few days. Because this is a
volunteer-maintained portfolio project, fixes are best-effort and on a
reasonable timeline rather than a guaranteed SLA.

## Scope

In scope:

- Scope/authorization bypasses (requests to hosts not in `--scope`, or scanning
  without `--i-have-authorization`).
- Unsafe probe behavior (destructive or non-benign payloads being sent).
- Report-generation issues (e.g. an XSS payload escaping HTML-escaping in the
  generated report).
- Crashes or resource exhaustion triggered by a malicious target response.

Out of scope:

- Findings produced **by** WAVE about some other system — those belong to that
  system's owner, not here.
- Using WAVE against targets you are not authorized to test. That is your
  responsibility, not a vulnerability in the tool (see the disclaimer in the
  README).

## Please do not

- Use this project to attack systems you don't own or have written permission to
  test.
- Report automated-scanner output against third-party sites as a vulnerability in
  WAVE.
