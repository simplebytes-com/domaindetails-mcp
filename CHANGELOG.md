# Changelog

## Unreleased · 2026-12-14

- Include RFC 10023 advertisements separately in marketplace reports and price comparisons.

## 1.3.0 - 2026-12-14

- Validate discovery tool arguments locally before any request: unknown fields, oversized lists, malformed extensions and non-domain input are rejected, and domains are sent as canonical ASCII.
- Limit RDAP and WHOIS API bodies to 4 MB and refuse redirects from the WHOIS API.
- Limit remote responses to 1 MB, accept JSON or SSE replies from the hosted marketplace search, reject malformed account and discovery payloads, and flatten remote error text to 300 characters without control characters.
- Report the package version as the MCP server version (was fixed at 1.1.0) and mark every tool read-only in its annotations.
- A failed sale-signal check no longer discards a completed `domain_lookup`.
- Require Node.js 20 or later, matching the upgraded SDK's dependencies. Node 18 is no longer supported.
- Release connections for rejected responses and accept CR-only SSE line endings and a leading byte order mark.
- Upgrade `@modelcontextprotocol/sdk` from 0.6 to 1.32 and esbuild to 0.28. `npm audit` reports no known vulnerabilities.
- README and `llms-install.md` list the nine hosted tools and the local tool set. 61 checks pass, including offline stdio checks of the source and bundled entrypoints.
- Merge the mcpservers.org badge from main.

- Add five hosted discovery tools over stdio and document Grok Build setup.

- Check single-label sale signals, exclude the entire ARPA tree, and count DNS TXT octets correctly for UTF-8 text.

- Add structured availability, bulk lookup, marketplace comparison, and opt-in read-only account history tools.

- Add RFC 10023 sale signals and asking prices through `domain_for_sale` and optional `include_for_sale` on registration lookups.

## 2026-12-14

- Add the mcpservers.org listing badge to the README.

## 2026-12-08 - Hosted server docs

- README documents the hosted remote server at https://mcp.domaindetails.com/mcp (four tools, no API key) with setup steps for Claude, Claude Code, ChatGPT, Cursor, VS Code and Gemini CLI.
- Add `gemini-extension.json` so the repo installs as a Gemini CLI extension pointing at the hosted server, and `llms-install.md` for agent-driven installs.

- Parent review hardening: reject explicit unsuccessful/array payloads and upstream diagnostics even when a domain label or parsed registration fields are present; four additional regressions bring verification to 39 passing checks.

## 1.2.1 - 2026-12-02

- Cross-review fixes (2026-12-02): raw-only parsing keeps `Registered on` creation dates and multi-line `Name servers:` blocks; upstream-failure diagnostics only match at line start or in diagnostic fields, so contact values such as `Service Unavailable LLC` stay valid; nameserver blocks end at blank lines and accept hostnames only. 44 checks pass.
- PR review fixes (2026-12-02): fully parse raw-only WHOIS contacts/registrar fields and reject service-unavailable/rate-limited diagnostics even alongside registration evidence. Add regressions for both response shapes.

- MCP-01: Keep WHOIS transport failures, API errors, empty payloads and diagnostic-only text as typed upstream errors. Parse raw-only API data correctly; require registration evidence for positive results and recognize explicit WHOIS no-match responses.
- Remove automatic localhost WHOIS fallback. Production uses the DomainDetails HTTPS API only.
- MCP-02: Send lookup fallback diagnostics to stderr so stdout contains only MCP JSON messages.
- Add synthetic provider regressions and official SDK stdio client tests for source and bundled entrypoints. Package version remains 1.2.0; these changes have not been published.
