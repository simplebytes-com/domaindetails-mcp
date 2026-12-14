import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { CallToolResultSchema, ListToolsResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { callDiscovery, discoveryArguments, discoveryDefinitions } from '../src/tools/discovery.js';
import { ResearchTools } from '../src/tools/research.js';
import { readJson, readText, plainText } from '../src/lib/http.js';

const path = relative => fileURLToPath(new URL(relative, import.meta.url));
const pkg = JSON.parse(readFileSync(path('../package.json'), 'utf8'));

test('discovery arguments are canonical, bounded and limited to declared fields', () => {
  assert.deepEqual(discoveryArguments('domain_generate', { idea: '  coffee \n roaster ', extensions: ['.COM', 'co.uk', 'com'], limit: 4 }),
    { idea: 'coffee roaster', extensions: ['com', 'co.uk'], limit: 4 });
  assert.deepEqual(discoveryArguments('domain_bulk_check', { domains: ['Example.COM.', 'example.com', 'bücher.de'] }),
    { domains: ['example.com', 'xn--bcher-kva.de'] });
  for (const [name, args] of [
    ['domain_generate', {}],
    ['domain_generate', { idea: '' }],
    ['domain_generate', { idea: 'x'.repeat(161) }],
    ['domain_generate', { idea: 'ok', limit: 11 }],
    ['domain_generate', { idea: 'ok', limit: 1.5 }],
    ['domain_generate', { idea: 'ok', extensions: [] }],
    ['domain_generate', { idea: 'ok', extensions: ['a', 'b', 'c', 'd', 'e'] }],
    ['domain_generate', { idea: 'ok', extensions: ['com/../x'] }],
    ['domain_generate', { idea: 'ok', extensions: ['a.b.c'] }],
    ['domain_generate', { idea: 'ok', token: 'secret' }],
    ['domain_alternatives', { domain: 'https://example.com/path' }],
    ['domain_alternatives', { domain: 'localhost' }],
    ['domain_alternatives', { domain: '127.0.0.1' }],
    ['domain_bulk_check', { domains: Array(11).fill('example.com') }],
    ['domain_bulk_check', { domains: 'example.com' }],
    ['domain_lifecycle', { domain: 'example.com', __proto__: { extra: 1 }, constructor: 1 }],
    ['domain_lifecycle', ['example.com']],
    ['domain_lifecycle', null],
    ['not_a_tool', { domain: 'example.com' }],
  ]) assert.throws(() => discoveryArguments(name, args), Error, name + ' ' + JSON.stringify(args));
});

test('invalid discovery calls never reach the network', async () => {
  let calls = 0;
  const request = async () => { calls++; return Response.json({ content: [], structuredContent: {} }); };
  await assert.rejects(callDiscovery('https://mcp.domaindetails.com', 'domain_lifecycle', { domain: 'a b.com' }, request));
  await assert.rejects(callDiscovery('https://mcp.domaindetails.com', 'marketplace_check', { domain: 'example.com' }, request));
  await assert.rejects(new ResearchTools(null, '', request).execute('domain_lifecycle', 'example.com'));
  assert.equal(calls, 0);
  for (const body of [{ content: [], structuredContent: [] }, { content: [], structuredContent: 'text' }, { structuredContent: {} }, []]) {
    await assert.rejects(callDiscovery('https://mcp.domaindetails.com', 'domain_lifecycle', { domain: 'example.com' },
      async () => Response.json(body)), /Invalid domain research response/);
  }
  await assert.rejects(callDiscovery('https://mcp.domaindetails.com', 'domain_lifecycle', { domain: 'example.com' },
    async () => new Response('', { status: 429 })), /Lookup limit/);
});

test('remote bodies are size limited and remote error text is flattened', async () => {
  await assert.rejects(readText(new Response('x'.repeat(2000)), 1000), /too large/);
  await assert.rejects(readText(new Response('x', { headers: { 'content-length': '5000' } }), 1000), /too large/);
  await assert.rejects(readJson(new Response('<html>')), /Invalid JSON/);
  assert.equal(plainText('one\u0000\n\u001b[31mtwo\u{2028}' + 'x'.repeat(500)).length, 300);
  assert.ok(!/[\p{Cc}\p{Zl}]/u.test(plainText('a\u0000b\nc\u{2028}d')));
  const tools = new ResearchTools(null, '', async () => Response.json({ content: [{ text: 'bad\n\u0007' + 'y'.repeat(900) }], isError: true }));
  await assert.rejects(tools.execute('domain_lifecycle', { domain: 'example.com' }), error => error.message.length <= 300 && !/[\n\u0007]/.test(error.message));
});

test('marketplace calls accept JSON or SSE replies and reject tool errors', async () => {
  const data = { domain: 'example.com', found: false, coverageStatus: 'complete', listings: [], checkedMarketplaces: ['sedo'], unreachableMarketplaces: [] };
  const rpc = { jsonrpc: '2.0', id: 1, result: { structuredContent: data } };
  const sse = body => new Response(body, { headers: { 'content-type': 'text/event-stream; charset=utf-8' } });
  const run = reply => new ResearchTools(null, '', async () => reply).execute('marketplace_check', { domain: 'example.com' });
  assert.equal((await run(Response.json(rpc))).status, 'not_listed');
  assert.equal((await run(sse(': ping\n\nevent: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\n\nevent: message\r\ndata: ' + JSON.stringify(rpc) + '\r\n\r\n'))).status, 'not_listed');
  assert.equal((await run(sse('event: message\rdata: ' + JSON.stringify(rpc) + '\r\r'))).status, 'not_listed');
  assert.equal((await run(sse(String.fromCharCode(0xFEFF) + 'data: ' + JSON.stringify(rpc) + '\n\n'))).status, 'not_listed');
  await assert.rejects(run(sse('event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{}}\n\n')), /unavailable/);
  await assert.rejects(run(Response.json({ jsonrpc: '2.0', id: 1, result: { isError: true, content: [] } })), /unavailable/);
  await assert.rejects(run(Response.json({ jsonrpc: '2.0', id: 1, result: {} })), /Invalid marketplace response/);
});

test('account responses must have the documented shape', async () => {
  for (const body of [[], { domains: 'x' }, { history: null }]) {
    const tools = new ResearchTools(null, 'synthetic', async () => Response.json(body));
    await assert.rejects(tools.execute('list_monitored_domains'), /Invalid Domain Details API response/);
    await assert.rejects(tools.execute('domain_change_history', { domain_id: 1 }), /Invalid Domain Details API response/);
  }
});

for (const entrypoint of ['../src/index.js', '../build/index.js']) {
  test(`${entrypoint}: advertises every read-only tool with the package version and rejects bad input locally`, { timeout: 10000 }, async () => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ['--require', path('./fixtures/offline.cjs'), path(entrypoint)],
      env: {},
      stderr: 'pipe',
    });
    const client = new Client({ name: 'synthetic-safety-client', version: '1.0.0' }, { capabilities: {} });
    try {
      await client.connect(transport);
      assert.deepEqual(client.getServerVersion(), { name: 'domaindetails-mcp', version: pkg.version });
      const { tools } = await client.request({ method: 'tools/list' }, ListToolsResultSchema);
      assert.deepEqual(tools.map(tool => tool.name), ['domain_lookup', 'domain_for_sale',
        ...discoveryDefinitions.map(tool => tool.name),
        'marketplace_check', 'compare_marketplace_prices', 'check_domain_availability', 'bulk_domain_lookup']);
      for (const tool of tools) {
        assert.equal(tool.annotations?.readOnlyHint, true, tool.name);
        assert.equal(tool.annotations?.destructiveHint, false, tool.name);
        assert.equal(tool.inputSchema.additionalProperties, false, tool.name);
      }
      for (const [name, args] of [
        ['domain_generate', { idea: 'ok', secret: 'x' }],
        ['domain_bulk_check', { domains: [] }],
        ['domain_purchase_options', { domain: 'http://example.com' }],
        ['marketplace_check', { domain: 'example' }],
        ['list_monitored_domains', {}],
        ['unknown_tool', {}],
      ]) {
        const result = await client.request({ method: 'tools/call', params: { name, arguments: args } }, CallToolResultSchema);
        assert.equal(result.isError, true, name);
        assert.doesNotMatch(result.content[0].text, /offline fixture/, name + ' must fail before any request');
      }
    } finally {
      await client.close();
    }
  });
}

test('registration lookups stop reading oversized RDAP and WHOIS bodies', async () => {
  const { RdapClient } = await import('../src/lib/rdap.js');
  const { WhoisClient } = await import('../src/lib/whois.js');
  const original = globalThis.fetch;
  const options = [];
  globalThis.fetch = async (url, init) => {
    options.push(init);
    return new Response('{"pad":"' + 'a'.repeat(4_100_000) + '"}', { headers: { 'content-type': 'application/json' } });
  };
  try {
    await assert.rejects(new RdapClient().lookupDomain('example.com'), /too large/);
    await assert.rejects(new WhoisClient().lookupDomain('example.com'), /too large/);
    assert.equal(options.at(-1).redirect, 'error');
  } finally {
    globalThis.fetch = original;
  }
});

test('rejected responses are cancelled so their connections are released', async () => {
  const cancelled = [];
  const tracked = (label, init) => {
    const response = new Response('x'.repeat(64), init);
    const cancel = response.body.cancel.bind(response.body);
    response.body.cancel = async () => { cancelled.push(label); return cancel(); };
    return response;
  };
  await assert.rejects(readText(tracked('length', { headers: { 'content-length': '5000' } }), 1000), /too large/);
  await assert.rejects(callDiscovery('https://mcp.domaindetails.com', 'domain_lifecycle', { domain: 'example.com' },
    async () => tracked('discovery', { status: 503 })), /temporarily unavailable/);
  await assert.rejects(new ResearchTools(null, '', async () => tracked('marketplace', { status: 502 }))
    .execute('marketplace_check', { domain: 'example.com' }), /HTTP 502/);
  await assert.rejects(new ResearchTools(null, 'synthetic', async () => tracked('account', { status: 401 }))
    .execute('list_monitored_domains'), /HTTP 401/);
  assert.deepEqual(cancelled, ['length', 'discovery', 'marketplace', 'account']);
});
