# Changelog

## 1.2.1 - 2026-12-02

- Release of the MCP-01/MCP-02 remediation below (typed WHOIS outages, lookup_status, protocol-only stdout).

## 2026-12-01 — Local audit remediation (MCP-01, MCP-02)

- Reject WHOIS outages, invalid payloads and unclassifiable responses with a typed unknown error; preserve explicit not-found responses and remove the implicit localhost fallback.
- Add lookup_status to library and MCP results, retain fallback errors, and export WhoisLookupError.
- Send MCP fallback diagnostics to stderr and start only one server through the CLI --mcp entry point.
- Add offline built-library and real stdio regression tests for both MCP entry points. Package identity remains domaindetails; no registry release or deployment is included.

## 2026-11-18 — GitHub synchronization

- Preserve existing CLI/library/MCP entry points, build outputs configuration, package metadata, and usage documentation on a separate branch from the rewritten remote main.
- Snapshot of existing local work for GitHub backup; this synchronization does not establish new build, editorial, submission, or deployment approval.


All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-01-30

### Added
- Initial release of domaindetails-mcp
- RDAP protocol support for domain lookups
- WHOIS fallback when RDAP fails
- Automatic registry detection for 50+ TLDs
- Comprehensive domain information including:
  - Registration and expiration dates
  - Domain status codes
  - Nameservers
  - Contact information (registrar, admin, technical)
  - DNSSEC information
- Model Context Protocol (MCP) integration via stdio transport
- `domain_lookup` tool with options for WHOIS preference and raw data
- Built-in support for gTLDs and ccTLDs
- Fallback to IANA bootstrap service for unknown TLDs
- GitHub Actions workflow for automated publishing
- Comprehensive documentation and usage examples

[1.0.0]: https://github.com/simplebytes-com/domaindetails-mcp/releases/tag/v1.0.0
