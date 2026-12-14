import { Resolver } from 'node:dns/promises';
import { domainToASCII } from 'node:url';
import { isIP } from 'node:net';

function normalizeDnsName(input) {
  const name = typeof input === 'string' ? input.trim().replace(/\.$/, '') : '';
  const ascii = /[\s\/:@?#%\\]/u.test(name) ? '' : domainToASCII(name);
  if (ascii.length > 253 || isIP(ascii) ||
      ascii.split('.').some(s => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))) {
    throw new Error('Expected a domain name');
  }
  return ascii;
}

// Registration and marketplace tools require a multi-label domain.
export function normalizeDomain(input) {
  const name = normalizeDnsName(input);
  if (!name.includes('.')) throw new Error('Expected a domain name');
  return name;
}

// RFC 10023 sections 2.1 and 2.4. Never concatenate multiple strings or
// follow untrusted links. Only expose machine-readable amounts to the model.
export function parseSaleRecords(records) {
  const prices = [];
  const seen = new Set();
  // resolveTxt returns one Latin-1 code unit per wire octet.
  for (const record of records) {
    if (record.length !== 1 || record[0].length > 255) continue;
    const value = record[0];
    if (!value.startsWith('v=FORSALE1;') || seen.has(value)) continue;
    seen.add(value);
    const price = /^v=FORSALE1;fval=([A-Z]+)([0-9]+(?:\.[0-9]+)?)$/.exec(value);
    if (price) prices.push({ currency: price[1], amount: price[2] });
  }
  return { status: seen.size ? 'advertised' : 'no_signal', prices };
}

export async function forSale(input, resolver = new Resolver({ timeout: 1800, tries: 1 })) {
  const domain = normalizeDnsName(input);
  const name = '_for-sale.' + domain;
  if (domain === 'arpa' || domain.endsWith('.arpa') || name.length > 253) return { domain, status: 'out_of_scope' };
  try {
    return { domain, ...parseSaleRecords(await resolver.resolveTxt(name)) };
  } catch (error) {
    return { domain, status: ['ENOTFOUND', 'ENODATA'].includes(error.code) ? 'no_signal' : 'unknown', prices: [] };
  }
}

export const saleTool = {
  name: 'domain_for_sale',
  description: 'Read an RFC 10023 DNS sale signal and optional asking prices. This is an unverified advertisement. Absence says nothing about availability.',
  inputSchema: { type: 'object', properties: { domain: { type: 'string', maxLength: 254 } }, required: ['domain'], additionalProperties: false },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }
};
