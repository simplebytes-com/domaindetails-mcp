// Wire contract for both hosted servers and the npm stdio client.
const domain = { type: 'string', maxLength: 253, description: 'Registrable domain, e.g. example.co.uk' };
const options = {
  extensions: {
    type: 'array',
    minItems: 1,
    maxItems: 4,
    items: { type: 'string', maxLength: 63 },
    description: 'Preferred public suffixes such as com, io or co.uk',
  },
  limit: { type: 'integer', minimum: 1, maximum: 10, default: 6 },
};
function define(name, title, description, properties, required) {
  return {
    name,
    title,
    description,
    inputSchema: { type: 'object', properties, required, additionalProperties: false },
    annotations: {
      title,
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  };
}
export const discoveryDefinitions = [
  define(
    'domain_generate',
    'Generate domain names',
    'Create domain candidates from short English keywords and check registration quotes. Includes marketplace checks for up to two unavailable candidates.',
    {
      idea: {
        type: 'string',
        minLength: 1,
        maxLength: 160,
        description: 'Public keywords describing the project',
      },
      ...options,
    },
    ['idea'],
  ),
  define(
    'domain_alternatives',
    'Find alternative domains',
    'Check spelling variants, related names and alternative extensions for a domain. Includes marketplace checks for up to two unavailable candidates.',
    { domain, ...options },
    ['domain'],
  ),
  define(
    'domain_bulk_check',
    'Check domain availability in bulk',
    'Check up to ten distinct domains for new registration and renewal prices at Namecheap. Unavailable does not prove registration.',
    { domains: { type: 'array', minItems: 1, maxItems: 10, items: domain } },
    ['domains'],
  ),
  define(
    'domain_purchase_options',
    'Compare domain purchase options',
    'Check new registration and estimated three-year cost or compare aftermarket asking prices and coverage. No transactions.',
    { domain },
    ['domain'],
  ),
  define(
    'domain_lifecycle',
    'Explain a domain’s lifecycle',
    'Explain registry status, expiry, holds, redemption and pending deletion from RDAP or WHOIS. No guaranteed release dates.',
    { domain },
    ['domain'],
  ),
];

export async function callDiscovery(base, name, args, request = fetch) {
  const response = await request(base.replace(/\/$/, '') + '/mcp/call-tool', {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(45000),
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ name, arguments: args }),
  });
  if (!response.ok)
    throw new Error(
      response.status === 429
        ? 'Lookup limit reached. Retry in a minute.'
        : 'Domain research is temporarily unavailable.',
    );
  const result = await response.json();
  if (!Array.isArray(result?.content) || (!result.isError && !result.structuredContent)) {
    throw new Error('Invalid domain research response.');
  }
  return result;
}
