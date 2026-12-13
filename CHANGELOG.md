# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.2] - 2026-12-13
### Fixed
- XSS module no longer reports reflections in non-HTML responses as findings (false positive).

## [0.1.1] - 2026-12-13
### Added
- Native interactive mode: `wave-scanner` with no args on a terminal launches a
  guided menu (reuses the real scan path, echoes the equivalent command, requires
  scope + typed authorization). Non-TTY runs still print usage and exit cleanly.
### Changed
- start.sh reduced to a thin wrapper over the native interactive command.

## [0.1.0] - 2026-12-13
### Added
- Initial public release: evidence-based CLI scanner with xss, sqli, bac, cmdi,
  misconfig modules plus subdomain/endpoint and hidden-parameter discovery.
  129-test suite, JSON + HTML reports, scope and authorization enforcement.
