# CLI/library/MCP audit lane — 2026-12-01

## Scope and Git handoff

- Owned repository: `/Users/julianengeltcg/projects_code/domaindetails/npm-packages/domaindetails-mcp` only.
- Remote: `git@github.com:simplebytes-com/domaindetails-mcp.git`.
- Package identity retained: `domaindetails@1.2.0` (CLI, library and MCP).
- Branch: `fix/audit-cli-mcp-20261201`.
- Required PR base: **`sync/local-work-20261118`**, explicitly not `main`.
- Verified base: `d7a32308c47484bc94ce67b9dbfb419c1308ae11`.
- Implementation commit: `1737859e177f376d8ef506760c3ad4338fc2db4b`.
- This repository's history is independent of the sibling `domaindetails-mcp-server` checkout. No sibling/index/Core changes, foreign-file patches, or worktrees were needed.

## Findings implemented locally

**MCP-01:** WHOIS HTTP errors, timeouts, JSON failures, failure payloads and responses without registration evidence reject with exported `WhoisLookupError`, code `WHOIS_UPSTREAM_ERROR`, lookupStatus `unknown`. A failure diagnostic is never synthesized as WHOIS registration data. Removed automatic localhost fallback. Explicit negative WHOIS responses remain `found: false`; positive evidence remains `found: true`. Formatted results add `lookup_status`. An authoritative RDAP not-found survives a failed WHOIS fallback with an explicit `fallback_error`; both providers failing still rejects (MCP `isError: true`).

**MCP-02:** Both fallback diagnostic branches now use stderr. The CLI `--mcp` path previously auto-started on import and explicitly started again; automatic startup now checks the entry filename so that CLI mode has one server. Direct MCP executable behavior is retained.

## Verification and self-review

- `npm test`: PASS, 20 tests (4 library/tool tests and 16 actual subprocess stdio tests), including a fresh build of all three deliverables.
- Node used: v22.23.1; installed dependencies reused; no package installation or registry operation.
- Built library coverage: WHOIS 503, timeout, malformed JSON, empty parsed response, empty registrar object, explicit API failure, diagnostic text, rate limit, diagnostic plus domain label, positive raw/parsed records, authoritative negatives, RDAP not-found plus WHOIS outage, exception recovery and both providers failing.
- Stdio coverage: `build/mcp-server.js` and `build/cli.js --mcp`; initialize, initialized notification, tools/list and tools/call for RDAP success, fallback success, RDAP exception, missing domain, WHOIS outage, empty WHOIS, diagnostic WHOIS and both-provider failure. Every stdout line parses as JSON, exactly one reply per request, exactly one server startup, and diagnostics are captured on stderr.
- All fetch calls in subprocesses are replaced by a fail-closed synthetic mock; library calls use synthetic mocks. No real provider requests, DB access, customer data or ambient database tests.
- `git diff --check`: PASS.
- Adversarial self-review against `origin/sync/local-work-20261118`: no remaining findings. Inspected WHOIS classification/error propagation, library and tool formatting, both MCP launch paths, protocol responses and test mocks. Grepped stdout calls: remaining console.log calls are only CLI help and ordinary CLI JSON output, outside MCP mode.

## Lane changelog proposal

Reject WHOIS upstream failures and unclassifiable responses as unknown, preserve explicit not-found responses and remove implicit localhost fallback. Keep MCP stdout protocol-only, route diagnostics to stderr, prevent duplicate CLI MCP startup, and add built-library/real stdio regressions. Applied to this owned repo's CHANGELOG.md; no common workspace changelog was edited.

## Touched-files manifest (repository-relative)

- `CHANGELOG.md`
- `README.md`
- `package.json`
- `src/lib.js`
- `src/lib/whois.js`
- `src/mcp-server.js`
- `src/tools/domain-lookup.js`
- `test/fixtures/mock-fetch.js`
- `test/library.test.js`
- `test/stdio.test.js`
- `docs/audit-remediation-2026-12-01-cli-mcp.md`

Generated `build/` artifacts are ignored and were not committed. No dependency or lockfile changes.

## Parent-owned release work and limits

Push and create the PR against `sync/local-work-20261118` explicitly. Review the documented error-semantics change, run the tests in the release environment, and verify supported real WHOIS response formats before a separately authorized release. Unknown raw formats fail conservatively rather than imply registration. Existing publication CI swallows test failures; run `npm test` as a required release gate independently (workflow was outside this finding scope). No push, PR, tag, deployment, npm publication, MCP registry publication, app upload or submission occurred here. These are local fixes and synthetic acceptance only; live clients, published package contents and production recovery were not verified.
