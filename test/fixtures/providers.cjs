// Preloaded only by tests. Every fetch is synthetic; unexpected requests fail closed.
const scenario = process.env.MCP_TEST_SCENARIO;
globalThis.fetch = async (input) => {
  const url = String(input);
  if (url === 'https://rdap.verisign.com/com/v1/domain/example.com') {
    if (['both-fail', 'primary-throws', 'whois-negative', 'diagnostic-both-fail'].includes(scenario)) {
      throw new Error('synthetic RDAP outage');
    }
    if (!['primary-success', 'whois-fails-rdap-success'].includes(scenario)) return new Response('{}', { status: 404 });
    return Response.json({ objectClassName: 'domain', ldhName: 'example.com' });
  }
  if (url === 'https://api.domaindetails.com/api/whois?domain=example.com') {
    if (['both-fail', 'fallback-fails', 'whois-fails-rdap-success'].includes(scenario)) return new Response('{}', { status: 503 });
    if (['diagnostic', 'diagnostic-both-fail'].includes(scenario)) return Response.json({ rawData: '% WHOIS information not available\n% Status: API lookup failed' });
    if (scenario === 'empty-parsed') return Response.json({ parsedData: {} });
    if (['both-negative', 'whois-negative', 'diagnostic-both-fail'].includes(scenario)) return Response.json({ rawData: 'No match for "EXAMPLE.COM".' });
    if (scenario === 'raw-success') return Response.json({ rawData: 'Domain Name: EXAMPLE.COM\nRegistrar: Synthetic Registrar' });
    return Response.json({ parsedData: { registrar: 'Synthetic Registrar', nameservers: ['ns.example.com'] } });
  }
  throw new Error('Unexpected fetch blocked by synthetic provider fixture');
};
