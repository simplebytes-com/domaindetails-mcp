# Changelog

## Unreleased

- MCP-01: Keep WHOIS transport failures, API errors, empty payloads and diagnostic-only text as typed upstream errors. Parse raw-only API data correctly; require registration evidence for positive results and recognize explicit WHOIS no-match responses.
- Remove automatic localhost WHOIS fallback. Production uses the DomainDetails HTTPS API only.
- MCP-02: Send lookup fallback diagnostics to stderr so stdout contains only MCP JSON messages.
- Add synthetic provider regressions and official SDK stdio client tests for source and bundled entrypoints. Package version remains 1.2.0; these changes have not been published.
