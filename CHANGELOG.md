# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Add IPv6 specific handling improvements
- Add geolocation visualization
- Add bulk report generation
- Add support for additional WHOIS sources
- Add support for historical WHOIS data

## [0.1.0] - 2026-12-25

First published release of the IP WHOIS Lookup Tool, promoting the previously semi-tested script to an installable, packaged Python CLI.

### Added
- Initial release of the IP WHOIS Lookup Tool with core functionality:
  - Multiple resolver implementations: IPWhois (RDAP), Python-WHOIS with domain resolution, and system WHOIS command integration
  - Automatic fallback between resolvers
  - Caching system to avoid unnecessary network requests, plus `--clean-cache` and `--no-cache` options
  - Multiple output formats (CSV, JSON, text) and rich console output with progress bars and color
  - Rate limiting, configurable timeouts, and parallel processing for bulk lookups
  - Comprehensive error handling, logging, and `--version` reporting
  - Documentation and usage examples, including `example_ips.txt`
- `ip-whois-tool` console entry point alongside `ip-whois` and `ip-lookup`, matching the distribution name so `uvx`/`uv tool run` works without `--from`
- Offline regression test suite (`tests/test_pr_fixes.py`) covering packaging, RDAP organization normalization, output rendering, and CLI behavior
- CI workflow running pytest and a wheel-build smoke test on Ubuntu and Windows (Python 3.11 and 3.13)

### Fixed
- Packaging of the `whois_tool.resolvers` subpackage and the `python-whois` (`PywhoisError`) import, so installed wheels include and load all resolvers
- Organization information is now extracted from RDAP results (registrant entity, `asn_description`, `network.name`) and surfaced consistently across CSV, JSON, and text output, with `None`/empty fields rendered as `Unknown`
- CLI usage and error messages now show the invoked command name instead of a hardcoded program name

### Changed
- Minimum supported Python version is now 3.9; Python 3.8 is no longer supported or tested in CI. Python 3.8 may still work if you pin `python-whois==0.9.5`, the last release compatible with it.

### Notes
- This is the initial public release with core functionality. Feedback and bug reports are welcome via the [issue tracker](https://github.com/SamPlaysKeys/ip_whois_tool/issues).
