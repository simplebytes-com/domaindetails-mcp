import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DomainLookup, WhoisClient, WhoisLookupError } from '../build/lib.js';
import { DomainLookupTool } from '../src/tools/domain-lookup.js';

const originalFetch = globalThis.fetch;
async function withFetch(mock, run) {
  globalThis.fetch = mock;
  try { await run(); } finally { globalThis.fetch = originalFetch; }
}

test('WHOIS outages, timeouts, JSON errors and unclassifiable responses are typed unknown errors', async () => {
  for (const mock of [
    async () => new Response('', { status: 503 }),
    async () => { throw new DOMException('Synthetic timeout', 'TimeoutError'); },
    async () => new Response('invalid json'),
    async () => Response.json({ parsedData: {} }),
    async () => Response.json({ parsedData: { registrar: {} } }),
    async () => Response.json({ error: 'failed', parsedData: { registrar: 'Synthetic' } }),
    async () => Response.json({ rawData: '% WHOIS information not available\n% Domain: example.com\n% Status: API lookup failed' }),
    async () => Response.json({ rawData: 'Rate limit exceeded' }),
    async () => Response.json({ rawData: 'Domain: example.com\nWHOIS lookup failed: connection refused' }),
  ]) {
    let calls = 0;
    await withFetch(async url => {
      calls++;
      assert.equal(new URL(url).hostname, 'api.domaindetails.com');
      return mock();
    }, async () => {
      await assert.rejects(new WhoisClient().lookupDomain('example.com'), error => {
        assert.ok(error instanceof WhoisLookupError);
        assert.equal(error.code, 'WHOIS_UPSTREAM_ERROR');
        assert.equal(error.lookupStatus, 'unknown');
        return true;
      });
      assert.equal(calls, 1, 'no localhost fallback');
    });
  }
});

test('library WHOIS recognizes positive and authoritative negative responses', async () => {
  for (const data of [
    { parsedData: { registrar: 'Synthetic Registrar' } },
    { rawData: 'Domain Name: EXAMPLE.COM\nRegistrar: Synthetic Registrar' },
    { rawData: 'Name Server: NS1.EXAMPLE.COM' },
  ]) {
    await withFetch(async () => Response.json(data), async () => {
      const result = await new DomainLookup().whois('example.com');
      assert.equal(result.found, true);
      assert.equal(result.lookup_status, 'found');
    });
  }
  for (const rawData of ['No match for "EXAMPLE.COM".', 'NOT FOUND', 'No entries found', 'Status: free']) {
    await withFetch(async () => Response.json({ parsedData: {}, rawData }), async () => {
      const result = await new DomainLookup().whois('example.com');
      assert.equal(result.found, false);
      assert.equal(result.lookup_status, 'not_found');
    });
  }
});

test('library and MCP tool preserve RDAP not-found with an explicit WHOIS fallback error', async () => {
  for (const client of [new DomainLookup(), new DomainLookupTool()]) {
    client.rdapClient.lookupDomain = async () => ({ domain: 'example.com', found: false, message: 'Domain not found in registry' });
    await withFetch(async () => new Response('', { status: 503 }), async () => {
      const result = client.lookup ? await client.lookup('example.com') : await client.execute({ domain: 'example.com' });
      assert.equal(result.found, false);
      assert.equal(result.lookup_status, 'not_found');
      assert.match(result.fallback_error, /WHOIS lookup failed: HTTP 503/);
      assert.equal(result.whois, undefined);
    });
  }
});

test('library lookup recovers from RDAP failure and rejects when both providers fail', async () => {
  const client = new DomainLookup();
  client.rdapClient.lookupDomain = async () => { throw new Error('Synthetic RDAP outage'); };
  await withFetch(async () => Response.json({ rawData: 'Domain Name: EXAMPLE.COM' }), async () => {
    const result = await client.lookup('example.com');
    assert.equal(result.found, true);
    assert.equal(result.fallback_used, true);
    assert.match(result.primary_method_error, /Synthetic RDAP outage/);
  });
  await withFetch(async () => new Response('', { status: 503 }), async () => {
    await assert.rejects(client.lookup('example.com'), /Both RDAP and WHOIS lookups failed/);
  });
});
