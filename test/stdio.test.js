import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { CallToolResultSchema, ListToolsResultSchema } from '@modelcontextprotocol/sdk/types.js';

const path = (relative) => fileURLToPath(new URL(relative, import.meta.url));
for (const entrypoint of ['../src/index.js', '../build/index.js']) {
  for (const [scenario, prefer_whois, expected] of [
    ['primary-success', false, { found: true, method: 'rdap' }],
    ['fallback-success', false, { found: true, method: 'whois', fallback_used: true }],
    ['raw-success', true, { found: true, method: 'whois' }],
    ['primary-throws', false, { found: true, method: 'whois', fallback_used: true }],
    ['both-negative', false, { found: false, method: 'rdap' }],
    ['whois-negative', true, { found: false, method: 'whois', fallback_error: 'synthetic RDAP outage' }],
    ['fallback-fails', false, { found: false, method: 'rdap', fallback_error: 'WHOIS API returned HTTP 503' }],
    ['both-fail', false, { isError: true }],
    ['diagnostic-both-fail', true, { isError: true }],
    ['whois-fails-rdap-success', true, { found: true, method: 'rdap', fallback_used: true, primary_method_error: 'WHOIS API returned HTTP 503' }],
    ['diagnostic', true, { found: false, method: 'rdap', fallback_used: true, primary_method_error: 'WHOIS response contains no registration data' }],
    ['empty-parsed', true, { found: false, method: 'rdap', fallback_used: true, primary_method_error: 'No usable WHOIS data available' }],
  ]) {
    test(`${entrypoint}: ${scenario}`, { timeout: 10000 }, async () => {
      let stdout = '';
      let stderr = '';
      const errors = [];
      class CapturingTransport extends StdioClientTransport {
        async start() {
          await super.start();
          this._process.stdout.on('data', chunk => { stdout += chunk; });
          this._process.stderr.on('data', chunk => { stderr += chunk; });
        }
      }
      const transport = new CapturingTransport({
        command: process.execPath,
        args: ['--require', path('./fixtures/providers.cjs'), path(entrypoint)],
        env: { MCP_TEST_SCENARIO: scenario },
        stderr: 'pipe',
      });
      const client = new Client({ name: 'synthetic-audit-client', version: '1.0.0' }, { capabilities: {} });
      client.onerror = error => errors.push(error);
      try {
        await client.connect(transport);
        const tools = await client.request({ method: 'tools/list' }, ListToolsResultSchema);
        assert.equal(tools.tools[0].name, 'domain_lookup');
        const result = await client.request({ method: 'tools/call', params: {
          name: 'domain_lookup', arguments: { domain: 'example.com', prefer_whois, include_raw: scenario === 'raw-success' }
        } }, CallToolResultSchema);
        if (expected.isError) {
          assert.equal(result.isError, true);
          assert.match(result.content[0].text, /Both RDAP and WHOIS lookups failed/);
        } else {
          assert.notEqual(result.isError, true);
          const data = JSON.parse(result.content[0].text);
          for (const [key, value] of Object.entries(expected)) assert.deepEqual(data[key], value, key);
          if (data.found && data.method === 'whois') assert.equal(data.whois.registrar, 'Synthetic Registrar');
        }
        if (scenario === 'raw-success') assert.match(JSON.parse(result.content[0].text).raw_data, /Domain Name: EXAMPLE.COM/);
        await client.ping();
        assert.deepEqual(errors, [], 'strict SDK must see no protocol parse errors');
        assert.ok(stdout.endsWith('\n'));
        const messages = stdout.trimEnd().split('\n').map(line => JSON.parse(line));
        assert.equal(messages.length, 4, 'initialize, list, call and ping responses');
        for (const message of messages) assert.equal(message.jsonrpc, '2.0');
        assert.match(stderr, /running on stdio/);
        if (scenario === 'fallback-success' || scenario === 'primary-throws') assert.match(stderr, /Primary method/);
      } finally {
        await client.close();
      }
    });
  }
}
