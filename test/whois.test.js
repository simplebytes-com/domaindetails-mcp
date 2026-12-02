import { test } from 'node:test';
import assert from 'node:assert/strict';
import { WhoisClient, WhoisUpstreamError } from '../src/lib/whois.js';

const domain = 'example.com';
test('raw-only envelopes retain all parsed contact and registration fields', () => {
  const rawData = 'Domain Name: EXAMPLE.COM\nRegistrar: Synthetic Registrar\nRegistrant Email: owner@example.test\nName Server: NS1.EXAMPLE.COM';
  const client = new WhoisClient();
  for (const parsedData of [undefined, {}]) {
    const result = client.formatApiResponse({ rawData, parsedData }, domain);
    assert.equal(result.registrar, 'Synthetic Registrar');
    assert.equal(result.registrant.email, 'owner@example.test');
    assert.deepEqual(result.nameservers, ['ns1.example.com']);
  }
});

test('failure diagnostics override domain labels and parsed registration evidence', () => {
  const client = new WhoisClient();
  for (const diagnostic of ['Service unavailable', 'Status: rate limited']) {
    for (const parsedData of [{}, { domainName: domain }, { registrar: 'Synthetic Registrar' }]) {
      assert.throws(() => client.formatApiResponse({ parsedData, rawData: `Domain Name: EXAMPLE.COM\n${diagnostic}` }, domain), WhoisUpstreamError);
    }
  }
});

test('WHOIS API transport and payload failures stay errors without localhost requests', async (t) => {
  for (const [label, response] of [
    ['HTTP 503', () => new Response('{}', { status: 503 })],
    ['timeout', () => { throw new DOMException('synthetic timeout', 'TimeoutError'); }],
    ['invalid JSON', () => new Response('invalid')],
    ['empty response', () => Response.json({})],
    ['empty contact defaults', () => Response.json({ parsedData: { registrar: {}, registrant: {}, nameservers: [''] } })],
    ['empty parsed data', () => Response.json({ parsedData: {} })],
    ['provider error', () => Response.json({ error: 'unavailable', parsedData: { registrar: 'diagnostic' } })],
    ['explicit unsuccessful payload', () => Response.json({ success: false, parsedData: { registrar: 'diagnostic' } })],
    ['array payload', () => Response.json([])],
    ['diagnostic text', () => Response.json({ rawData: '% WHOIS information not available\n% Status: API lookup failed' })],
    ['diagnostic with domain label', () => Response.json({ rawData: 'Domain Name: EXAMPLE.COM\nWHOIS lookup failed: connection refused' })],
    ['diagnostic with parsed fields', () => Response.json({ parsedData: { registrar: 'Synthetic' }, rawData: 'Rate limit exceeded' })],
    ['invalid raw type', () => Response.json({ rawData: { error: 'unavailable' } })],
  ]) {
    await t.test(label, async () => {
      const calls = [];
      t.mock.method(globalThis, 'fetch', async (url) => { calls.push(url); return response(); });
      await assert.rejects(new WhoisClient().lookupDomain(domain), (error) =>
        error instanceof WhoisUpstreamError && error.code === 'WHOIS_UPSTREAM_ERROR');
      assert.deepEqual(calls, ['https://api.domaindetails.com/api/whois?domain=example.com']);
      t.mock.restoreAll();
    });
  }
});

test('WHOIS positives and explicit registry negatives retain their meaning', () => {
  const client = new WhoisClient();
  assert.equal(client.formatApiResponse({ parsedData: { registrar: 'Synthetic Registrar' } }, domain).found, true);
  assert.equal(client.formatApiResponse({ rawData: 'Domain Name: EXAMPLE.COM\nRegistrar: Synthetic Registrar' }, domain).found, true);
  for (const rawData of ['No match for "EXAMPLE.COM".', 'NOT FOUND', 'Status: free', 'Domain example.com is not registered']) {
    assert.equal(client.formatApiResponse({ parsedData: {}, rawData }, domain).found, false);
  }
  for (const text of ['', '% Status: API lookup failed', 'Service unavailable', 'Status: rate limited', '% Domain: example.com']) {
    assert.throws(() => client.parseWhoisResponse(text, domain), WhoisUpstreamError);
  }
});

test('raw-only enrichment formats keep creation date and multi-line nameservers', () => {
  const rawData = 'Registered on: 2020-01-01\nName servers:\n ns1.example.com\n ns2.example.com 192.0.2.1\n\nRegistrar: Synthetic Registrar\nRegistrant Email: owner@example.test';
  const result = new WhoisClient().formatApiResponse({ rawData, parsedData: {} }, domain);
  assert.equal(result.registrar, 'Synthetic Registrar');
  assert.equal(result.registrant.email, 'owner@example.test');
  assert.equal(result.dates.created, '2020-01-01T00:00:00.000Z');
  assert.deepEqual(result.nameservers, ['ns1.example.com', 'ns2.example.com']);
});

test('diagnostic phrases inside contact values are registration data, not failures', () => {
  const client = new WhoisClient();
  const rawData = 'Domain Name: EXAMPLE.COM\nRegistrar: Synthetic Registrar\nRegistrant Organization: Service Unavailable LLC\nAdmin Name: Rate Limit Exceeded Holdings';
  const result = client.formatApiResponse({ rawData, parsedData: {} }, domain);
  assert.equal(result.found, true);
  assert.equal(result.registrant.organization, 'Service Unavailable LLC');
  for (const diagnostic of ['Service unavailable', 'Status: rate limited', '% Rate limit exceeded', 'Error: access denied']) {
    assert.throws(() => client.parseWhoisResponse(`Registrar: Synthetic\n${diagnostic}`, domain), WhoisUpstreamError);
  }
});

test('multi-line nameserver blocks stop at a blank line and accept hostnames only', () => {
  const rawData = 'Registrar: Synthetic Registrar\nName servers:\n ns1.example.com 192.0.2.1\n not/a.host\n\nwww.example.net/terms\nns9.example.org';
  const result = new WhoisClient().parseWhoisResponse(rawData, domain);
  assert.deepEqual(result.nameservers, ['ns1.example.com']);
});
