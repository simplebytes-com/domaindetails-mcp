import { ResearchTools } from './tools/research.js';
import { forSale, saleTool } from './for-sale.js';
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { DomainLookupTool } from "./tools/domain-lookup.js";
import { readFileSync } from "node:fs";

// package.json sits one level above both src/ and build/.
const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

/**
 * DomainDetails MCP Server
 * Provides comprehensive domain research tools including RDAP, WHOIS, and DNS lookup
 */
class DomainDetailsMcpServer {
  constructor() {
    this.server = new Server(
      {
        name: "domaindetails-mcp",
        version,
      },
      {
        capabilities: {
          tools: {},
        },
      }
    );

    this.domainLookupTool = new DomainLookupTool();
    this.research = new ResearchTools(this.domainLookupTool);
    this.setupHandlers();
  }

  setupHandlers() {
    // List available tools
    this.server.setRequestHandler(ListToolsRequestSchema, async () => {
      return {
        tools: [this.domainLookupTool.getToolDefinition(), saleTool, ...this.research.definitions],
      };
    });

    // Handle tool execution
    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { name, arguments: args } = request.params;

      try {
        if (args != null && (typeof args !== 'object' || Array.isArray(args))) throw new Error('Expected an arguments object');
        const result = name === 'domain_for_sale' ? await forSale(args?.domain)
          : name === 'domain_lookup' ? await this.domainLookupTool.execute(args)
          : await this.research.execute(name, args);
        return {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
        };
      } catch (error) {
        return {
          content: [
            {
              type: "text",
              text: `Error: ${error.message}`,
            },
          ],
          isError: true,
        };
      }
    });
  }

  async run() {
    const transport = new StdioServerTransport();
    await this.server.connect(transport);

    // Log to stderr so it doesn't interfere with stdio communication
    console.error("DomainDetails MCP Server running on stdio");
  }
}

// Start the server
const server = new DomainDetailsMcpServer();
server.run().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});
