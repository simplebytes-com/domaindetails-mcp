import { test } from 'node:test';
import assert from 'node:assert/strict';
import { WhoisClient, WhoisUpstreamError } from '../src/lib/whois.js';

const domain = 'example.com';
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
