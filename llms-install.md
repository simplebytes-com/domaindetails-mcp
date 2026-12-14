# Installing DomainDetails MCP

Use the hosted server. It needs no install, no API key and no environment variables.

- Transport: Streamable HTTP
- URL: `https://mcp.domaindetails.com/mcp`

For clients that only support stdio servers, use the npm package instead:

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

The stdio package (1.3.0 and later) provides `domain_lookup`, `domain_for_sale`, availability and marketplace checks, and the five discovery tools (`domain_generate`, `domain_alternatives`, `domain_bulk_check`, `domain_purchase_options`, `domain_lifecycle`). The hosted server also has `marketplace_search`, `domain_pricing` and `dns_lookup`. Every tool is read-only.

Optional: set `DOMAINDETAILS_TOKEN` in the client environment to enable three read-only account tools. Never paste the token into a prompt.

Verify the install by asking: "Who is the registrar for example.com?"
