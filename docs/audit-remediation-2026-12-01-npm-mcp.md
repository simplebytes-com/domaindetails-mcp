# npm MCP remediation handoff — 2026-12-01

Repository: `simplebytes-com/domaindetails-mcp`
Canonical checkout: `/Users/julianengeltcg/projects_code/domaindetails/npm-packages/domaindetails-mcp-server`
Branch: `fix/audit-npm-mcp-20261201`
Fresh fetched base: `origin/main` at `9239b08dd2cff4f014fa1dd71dc3a728794de604`.
Implementation milestone: `717f804eca49a5c88d3959355e7466999f507f7c`.
Parent owns push and features PR creation against this repository's main. No CLI/library branch history was merged.

## Findings addressed

- **MCP-01:** `WhoisUpstreamError` (`WHOIS_UPSTREAM_ERROR`) represents transport, HTTP, invalid JSON, unsuccessful API, empty and unusable WHOIS responses. Failure text is never manufactured as WHOIS data. Raw-only responses are parsed correctly. Positive results require registration fields or a matching domain-name record; diagnostic-only and status-only payloads remain errors. Explicit known registry no-match responses return `found: false`. Empty contact defaults do not count as registration evidence.
- **MCP-02:** Both fallback log sites now use stderr. Actual SDK clients exercise source and built stdio entrypoints; tests capture every stdout line and require JSON-RPC messages without parse errors.
- Removed implicit `http://localhost:3001` WHOIS fallback; no replacement development endpoint configuration was introduced.

Public tool name, parameters and successful result shape remain compatible. Both-method outages return MCP `isError: true` using the existing handler. An authoritative RDAP negative plus failed WHOIS retains the RDAP negative with `fallback_error`, preserving useful evidence and the existing contract. A failed WHOIS primary with a successful RDAP fallback retains `primary_method_error`. Unknown WHOIS formats are conservative errors, not definitive unregistered results. README documents these semantics.

## Changelog proposal

The repository-local `CHANGELOG.md` records unreleased MCP-01/MCP-02 fixes, localhost fallback removal and synthetic transport regressions. Package version remains `1.2.0`; there was no npm publication or registry change. No shared parent changelog was edited.

## Touched-files manifest

All paths are relative to the canonical checkout:

- `src/lib/whois.js` — typed failures, response classification and no local fallback.
- `src/tools/domain-lookup.js` — stderr fallback diagnostics.
- `package.json` — test script that builds before running synthetic tests; dependencies/version unchanged.
- `test/fixtures/providers.cjs` — fail-closed synthetic fetch preload; no real provider requests.
- `test/whois.test.js` — transport/payload/negative/positive semantic regressions.
- `test/stdio.test.js` — SDK subprocess client tests for source and bundled entrypoints.
- `README.md` — error semantics, removed local fallback and test instructions.
- `CHANGELOG.md` — repository-local unreleased changes.
- `docs/audit-remediation-2026-12-01-npm-mcp.md` — this handoff.

Ignored `build/index.js` was regenerated locally by the existing build; no generated bundle is tracked. No lockfile or dependency change; no foreign-file patch is needed.

## Verification and self-review

- `npm test`: build passed, **35/35 checks passed**, including **24 real SDK stdio sessions** (12 scenarios each for source and built entrypoints). Sessions initialize, list tools, call the tool and ping; default no-raw output and explicit raw output are covered.
- Scenarios include primary success, not-found fallback, thrown-primary fallback, raw WHOIS success, both negatives, negative plus outage, both failures, diagnostic-only failure, empty parsed response, and WHOIS outage recovered by RDAP.
- Unit regressions include HTTP 503, timeout, malformed JSON, empty response/contacts, unsuccessful provider payload, diagnostic text and invalid raw type. Every fetch is mocked; no database, customer event, real lookup, paid provider call or production change was used.
- `git diff --check`: passed.
- `npm pack --dry-run --ignore-scripts --json`: passed. npm still ran the existing prepare/build hook; planned contents were LICENSE, README.md, package.json and build/index.js only. No tarball or registry publication was created.
- Runtime used: Node `v22.23.1`, installed MCP SDK `0.6.1`. No SDK upgrade was needed for the negotiated protocol.
- Read the adversarial-code-review skill and reviewed the full source/test/docs diff against origin/main, including error paths, structured/raw payload handling and client stream capture. **No remaining actionable findings introduced by this change.**
- Official transport reference: https://modelcontextprotocol.io/specification/2025-11-25/basic/transports (stdio: newline-delimited protocol JSON on stdout; diagnostics permitted on stderr).

## Remaining release checks owned by parent

Review and push this branch, create the features PR, and run any required CI. No push, PR, deployment, app upload or publish occurred in this lane. Before a separately authorized npm release, choose a release version, rebuild/package and validate the tarball installation and supported Node runtimes. Live provider and real desktop-client acceptance remain unverified; deterministic local SDK transport tests do not establish that the currently published package or hosted services are fixed.

## Parent review follow-up

Parent review reproduced two residual false-positive shapes before publication: `success:false` with parsed registration fields, and a failure diagnostic accompanied by a matching `Domain Name` label. The final source rejects explicit unsuccessful/array payloads and failure diagnostics before considering registration evidence. Four new payload regressions cover these cases, including diagnostic-plus-parsed-fields. The stdio expectation now checks the explicit failure-diagnostic reason. Final parent verification supersedes the earlier 35-check milestone: all 39 checks pass, retaining 24 real SDK stdio sessions. No network/provider mutation was used.
