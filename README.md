# DomainDetails MCP Server

[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/simplebytes-com/domaindetails-mcp)

A Model Context Protocol (MCP) server that provides comprehensive domain research tools including RDAP, WHOIS, and DNS lookup capabilities.

## Hosted server (no install)

DomainDetails runs a hosted remote MCP server with read-only tools and no API key:

```
https://mcp.domaindetails.com/mcp
```

| Tool | What it does |
|---|---|
| `domain_lookup` | RDAP with WHOIS fallback: registration status, registrar, dates, status codes, nameservers |
| `marketplace_search` | Whether a domain is listed for sale on eight aftermarket platforms, with asking prices |
| `domain_pricing` | Registration and renewal prices from Namecheap |
| `dns_lookup` | A, AAAA, MX, TXT, NS, CNAME, SOA and other DNS records |
| `domain_generate` | Domain candidates from short keywords, with registration quotes |
| `domain_alternatives` | Spelling variants, related names and other extensions for a domain |
| `domain_bulk_check` | Registration and renewal quotes for up to ten domains |
| `domain_purchase_options` | New registration cost or aftermarket asking prices for one domain |
| `domain_lifecycle` | Registry status, expiry, holds, redemption and pending deletion |

- **Claude (web and desktop)**: Settings > Connectors > Add custom connector, then paste the URL.
- **Claude Code**: `claude mcp add --transport http domaindetails https://mcp.domaindetails.com/mcp`
- **ChatGPT**: with developer mode on, add a custom connector using `https://chatgpt.domaindetails.com/mcp` (same tools plus result widgets).
- **Grok Build**: `grok mcp add --transport http domaindetails https://mcp.domaindetails.com/mcp`
- **VS Code**: `code --add-mcp '{"name":"domaindetails","type":"http","url":"https://mcp.domaindetails.com/mcp"}'`
- **Gemini CLI**: `gemini extensions install https://github.com/simplebytes-com/domaindetails-mcp`
- **Any other client**: point it at the URL using Streamable HTTP transport.

Setup guides and privacy details: https://domaindetails.com/mcp-server

### Domain discovery

The npm package (1.3.0 and later) also exposes these five tools over local stdio. They call the hosted service. They send public keywords, domain names and extension choices, never your account token. Generated names may be checked with Namecheap and marketplaces, so avoid confidential ideas.

Arguments are validated locally before any request: unknown fields are rejected, domains are converted to ASCII, and lists are capped at the sizes shown.

| Tool | Example arguments |
|---|---|
| `domain_generate` | `{"idea":"coffee roaster","extensions":["com","co"],"limit":4}` |
| `domain_alternatives` | `{"domain":"example.com","extensions":["io","co.uk"]}` |
| `domain_bulk_check` | `{"domains":["example.com","example.org"]}` (up to 10) |
| `domain_purchase_options` | `{"domain":"example.com"}` (registration or aftermarket, no transaction) |
| `domain_lifecycle` | `{"domain":"example.com"}` (registry stages, no guaranteed drop date) |

The npm package runs a local stdio server. The following tools run locally or through the hosted marketplace search. Every tool is read-only and returns JSON text and structured results. Hosted and account responses are limited to 1 MB, and RDAP and WHOIS API responses to 4 MB. Redirects are refused everywhere except RDAP, where registries may redirect. Requires Node.js 20 or later.

| Local tool | Input and behavior |
|---|---|
| `domain_lookup` | Registration details for a domain |
| `check_domain_availability` | A domain name. Returns null when registration evidence is inconclusive |
| `bulk_domain_lookup` | `domains` array of 1–10 names, with two lookups in flight |
| `marketplace_check` | A domain name. Shows listed, not listed and unknown results |
| `compare_marketplace_prices` | A domain name. Ranks fixed prices independently by currency |
| `domain_for_sale` | A domain name. Reads the DNS sale indicator |

Marketplace calls send the selected domain to the hosted Domain Details MCP service. Registration evidence does not guarantee that a registrar will sell a name.

To enable read-only account tools, provide a Domain Details session bearer token through `DOMAINDETAILS_TOKEN` in your trusted local MCP client environment. Never paste the token into a prompt. Any client with access to that server can read your monitoring data. Remove the variable and restart to disable access. Session expiry requires a new token. Account entitlement checks still apply.

- `list_monitored_domains` takes no arguments and returns domain IDs.
- `domain_change_history` takes an integer `domain_id` and returns up to 50 recent changes.
- `domain_price_history` takes an integer `domain_id` and returns up to 100 marketplace observations.

## Features

- **RDAP First**: Uses modern RDAP protocol for structured domain data
- **WHOIS Fallback**: Automatically falls back to WHOIS when RDAP fails
- **Registry Detection**: Automatically detects the correct RDAP/WHOIS server for any TLD
- **Comprehensive Coverage**: Supports 50+ TLDs including gTLDs and ccTLDs
- **Easy Integration**: Works with any MCP-compatible client (Claude Desktop, IDEs, etc.)

## Installation

```bash
npm install domaindetails-mcp
```

Or use directly with npx:

```bash
npx domaindetails-mcp
```

## Usage

### Claude Desktop

Add to your Claude Desktop configuration file:

**MacOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`

**Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "domaindetails": {
      "command": "npx",
      "args": ["-y", "domaindetails-mcp"]
    }
  }
}
```

### Claude Code

Add to your Claude Code MCP settings:

```bash
claude mcp add domaindetails -- npx -y domaindetails-mcp
```

Or manually add to `~/.claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "domaindetails": {
      "command": "npx",
      "args": ["-y", "domaindetails-mcp"]
    }
  }
}
```

### Grok Build

```sh
grok mcp add domaindetails npx -- -y domaindetails-mcp
```

### Windsurf

Add to your Windsurf MCP configuration at `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "domaindetails": {
      "command": "npx",
      "args": ["-y", "domaindetails-mcp"]
    }
  }
}
```

### Other MCP Clients

For any MCP-compatible client, use:
- **Command**: `npx`
- **Args**: `["-y", "domaindetails-mcp"]`

Or if installed globally:
- **Command**: `domaindetails-mcp`

## Available Tools

### `domain_lookup`

Look up comprehensive domain information using RDAP protocol with WHOIS fallback.

**Parameters:**
- `domain` (string, required): The domain name to look up (e.g., example.com)
- `prefer_whois` (boolean, optional): If true, use WHOIS instead of RDAP as primary method
- `include_raw` (boolean, optional): If true, include raw protocol response data

**Example Response:**
```json
{
  "domain": "example.com",
  "found": true,
  "method": "rdap",
  "timestamp": "2025-01-21T10:30:00Z",
  "status": ["client transfer prohibited"],
  "nameservers": ["ns1.example.com", "ns2.example.com"],
  "rdap": {
    "registration_date": "1995-08-14T04:00:00Z",
    "expiration_date": "2025-08-13T04:00:00Z",
    "contacts": [...],
    "dnssec": {...}
  }
}
```

### Lookup failures

WHOIS transport errors, unsuccessful API payloads and diagnostic-only responses are errors, never evidence that a domain is registered. If both lookup methods fail, the MCP tool returns `isError: true`. A successful fallback retains the existing result shape and includes the primary error when applicable. When RDAP returns an authoritative not-found and WHOIS fails, the RDAP result remains `found: false` with `fallback_error`; that field means WHOIS did not confirm the result.

WHOIS uses the DomainDetails HTTPS API. It no longer probes `localhost:3001` automatically. Diagnostics go to stderr; stdout is reserved for newline-delimited MCP JSON messages, as required by the [official transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).

## Supported TLDs

The server includes built-in registry detection for 50+ TLDs:

**Generic TLDs**: com, net, org, info, biz, name, pro, xyz, top, site, online, tech, store, app, dev, io, ai, co, me, tv, cc

**Country Code TLDs**: uk, ca, au, de, fr, nl, be, ch, at, it, es, se, no, dk, fi, ie, pl, cz, sk, hu, ro, bg, hr, si, lv, lt, ee

For unsupported TLDs, the server will attempt to fetch registry information from IANA's bootstrap service.

## Related Packages

- **[domaindetails](https://www.npmjs.com/package/domaindetails)** - CLI tool and library for domain lookups (includes this MCP server)

## Development

```bash
# Clone repository
git clone https://github.com/simplebytes-com/domaindetails-mcp.git
cd domaindetails-mcp

# Install dependencies
npm install

# Build
npm run build

# Run synthetic unit and actual stdio client tests (also builds first)
npm test

# Start locally
node build/index.js
```

## License

MIT

## Support

For issues and questions:
- GitHub Issues: https://github.com/simplebytes-com/domaindetails-mcp/issues
- Website: https://domaindetails.com

## Related Projects

- [DomainDetails.com](https://domaindetails.com) - Full-featured domain research SaaS
- [domaindetails](https://www.npmjs.com/package/domaindetails) - CLI and library version

## Local DNS sale signals

Run `domain_for_sale` with `{"domain":"example.com"}` or pass `"include_for_sale": true` to the local registration lookup. This sends one extra TXT query to your configured DNS resolver. The default lookup keeps its existing behavior.

The [RFC 10023](https://www.rfc-editor.org/rfc/rfc10023.html) result distinguishes `advertised`, `no_signal`, `unknown` and `out_of_scope`. Asking prices retain decimal precision as strings. Other optional DNS content is ignored. Anyone controlling DNS can publish an advertisement. Verify ownership and pricing independently.
