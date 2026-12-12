import { Resolver } from 'node:dns/promises';
import { domainToASCII } from 'node:url';
import { isIP } from 'node:net';

export function normalizeDomain(input) {
  const name = typeof input === 'string' ? input.trim().replace(/\.$/, '') : '';
  const ascii = /[\s\/:@?#%\\]/u.test(name) ? '' : domainToASCII(name);
  if (!ascii.includes('.') || ascii.length > 253 || isIP(ascii) ||
      ascii.split('.').some(s => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))) {
    throw new Error('Expected a domain name');
  }
  return ascii;
}

// RFC 10023 sections 2.1 and 2.4. Never concatenate multiple strings or
// follow untrusted links. Only expose machine-readable amounts to the model.
export function parseSaleRecords(records) {
  const prices = [];
  const seen = new Set();
  for (const record of records) {
    if (record.length !== 1 || Buffer.byteLength(record[0]) > 255) continue;
    const value = record[0];
    if (!value.startsWith('v=FORSALE1;') || seen.has(value)) continue;
    seen.add(value);
    const price = /^v=FORSALE1;fval=([A-Z]+)([0-9]+(?:\.[0-9]+)?)$/.exec(value);
    if (price) prices.push({ currency: price[1], amount: price[2] });
  }
  return { status: seen.size ? 'advertised' : 'no_signal', prices };
}

export async function forSale(input, resolver = new Resolver({ timeout: 1800, tries: 1 })) {
  const domain = normalizeDomain(input);
  const name = '_for-sale.' + domain;
  if (domain.endsWith('.arpa') || name.length > 253) return { domain, status: 'out_of_scope' };
  try {
    return { domain, ...parseSaleRecords(await resolver.resolveTxt(name)) };
  } catch (error) {
    return { domain, status: ['ENOTFOUND', 'ENODATA'].includes(error.code) ? 'no_signal' : 'unknown', prices: [] };
  }
}

export const saleTool = {
  name: 'domain_for_sale',
  description: 'Read an RFC 10023 DNS sale signal and optional asking prices. This is an unverified advertisement. Absence says nothing about availability.',
  inputSchema: { type: 'object', properties: { domain: { type: 'string' } }, required: ['domain'], additionalProperties: false }
};
