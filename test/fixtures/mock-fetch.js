// Preloaded in subprocesses: no request can reach the network.
const scenario = process.env.LOOKUP_TEST_SCENARIO;
globalThis.fetch = async (input) => {
  const url = new URL(input);
  if (url.hostname === 'rdap.verisign.com' && url.pathname === '/com/v1/domain/example.com') {
    if (scenario === 'rdap-found') return Response.json({ objectClassName: 'domain', ldhName: 'EXAMPLE.COM' });
    if (scenario === 'rdap-error' || scenario === 'both-error') throw new Error('Synthetic RDAP failure');
    return new Response('', { status: 404 });
  }
  if (url.hostname === 'api.domaindetails.com' && url.pathname === '/api/whois' && url.searchParams.get('domain') === 'example.com') {
    switch (scenario) {
      case 'whois-outage': case 'both-error': return new Response('', { status: 503 });
      case 'whois-empty': return Response.json({ parsedData: {} });
      case 'whois-diagnostic': return Response.json({ rawData: '% WHOIS information not available\n% Domain: example.com\n% Status: API lookup failed' });
      case 'missing': return Response.json({ rawData: 'No match for "EXAMPLE.COM".' });
      default: return Response.json({ parsedData: { registrar: 'Synthetic Registrar' }, rawData: 'Domain Name: EXAMPLE.COM\nRegistrar: Synthetic Registrar' });
    }
  }
  throw new Error('Blocked unexpected test request');
};
