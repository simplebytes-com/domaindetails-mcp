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

The stdio package provides `domain_lookup` only. The hosted server adds `marketplace_search`, `domain_pricing` and `dns_lookup`.

Verify the install by asking: "Who is the registrar for example.com?"
