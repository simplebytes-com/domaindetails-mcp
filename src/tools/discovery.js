import { normalizeDomain } from '../for-sale.js';
import { readJson, plainText, discard } from '../lib/http.js';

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

const names = new Set(discoveryDefinitions.map(tool => tool.name));
const fail = message => { throw new Error(message); };

// Validate locally before anything leaves the machine: only declared fields,
// bounded sizes, canonical ASCII domain names.
export function discoveryArguments(name, input) {
  const tool = discoveryDefinitions.find(t => t.name === name) || fail('Unknown tool: ' + name);
  if (input === null || typeof input !== 'object' || Array.isArray(input)) fail('Expected an arguments object');
  const allowed = tool.inputSchema.properties;
  for (const key of Object.keys(input)) if (!Object.hasOwn(allowed, key)) fail('Unknown argument: ' + plainText(key, 40));
  for (const key of tool.inputSchema.required) if (input[key] === undefined) fail('Missing argument: ' + key);
  const args = {};
  if (input.idea !== undefined) {
    const idea = typeof input.idea === 'string' ? input.idea.replace(/\s+/g, ' ').trim() : '';
    if (!idea || idea.length > 160 || /[\u0000-\u001f\u007f-\u009f]/.test(idea)) fail('Expected 1 to 160 characters of keywords');
    args.idea = idea;
  }
  if (input.domain !== undefined) args.domain = normalizeDomain(input.domain);
  if (input.domains !== undefined) {
    if (!Array.isArray(input.domains) || !input.domains.length || input.domains.length > 10) fail('Supply 1 to 10 domains');
    args.domains = [...new Set(input.domains.map(normalizeDomain))];
  }
  if (input.extensions !== undefined) {
    if (!Array.isArray(input.extensions) || !input.extensions.length || input.extensions.length > 4) fail('Supply 1 to 4 extensions');
    args.extensions = [...new Set(input.extensions.map(value => {
      const ext = typeof value === 'string' ? value.trim().toLowerCase().replace(/^\./, '') : '';
      if (ext.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)?$/.test(ext)) fail('Expected extensions such as com or co.uk');
      return ext;
    }))];
  }
  if (input.limit !== undefined) {
    if (!Number.isInteger(input.limit) || input.limit < 1 || input.limit > 10) fail('Expected a limit from 1 to 10');
    args.limit = input.limit;
  }
  return args;
}

export async function callDiscovery(base, name, input, request = fetch) {
  if (!names.has(name)) fail('Unknown tool: ' + name);
  const args = discoveryArguments(name, input);
  const response = await request(base.replace(/\/$/, '') + '/mcp/call-tool', {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(45000),
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ name, arguments: args }),
  });
  if (!response.ok) {
    await discard(response);
    throw new Error(
      response.status === 429
        ? 'Lookup limit reached. Retry in a minute.'
        : 'Domain research is temporarily unavailable.',
    );
  }
  const result = await readJson(response);
  const structured = result?.structuredContent;
  if (!Array.isArray(result?.content)
      || (!result.isError && (structured === null || typeof structured !== 'object' || Array.isArray(structured)))) {
    throw new Error('Invalid domain research response.');
  }
  return result;
}
