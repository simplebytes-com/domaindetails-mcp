import { discoveryDefinitions, callDiscovery } from './discovery.js';
import { normalizeDomain } from '../for-sale.js';
import { readJson, plainText, discard } from '../lib/http.js';

const readOnly = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

function tool(name, description, properties = {}) {
  return { name, description, inputSchema: { type: 'object', properties,
    required: Object.keys(properties), additionalProperties: false }, annotations: readOnly };
}
const domain = { domain: { type: 'string' } };
const monitored = { domain_id: { type: 'integer', minimum: 1, description: 'ID from list_monitored_domains' } };

export function researchDefinitions(authenticated) {
  const tools = [
    ...discoveryDefinitions,
    tool('marketplace_check', 'Check marketplace listing evidence. Provider failures remain unknown.', domain),
    tool('compare_marketplace_prices', 'Rank fixed asking prices within each currency. Bids and offers are listed separately.', domain),
    tool('check_domain_availability', 'Check registration evidence. A missing registry entry does not guarantee registrability.', domain),
    tool('bulk_domain_lookup', 'Check registration evidence for up to ten domains. Each domain can fail independently.',
      { domains: { type: 'array', minItems: 1, maxItems: 10, items: domain.domain } }),
  ];
  if (authenticated) tools.push(
    tool('list_monitored_domains', 'Read your Domain Details monitoring list and check times.'),
    tool('domain_change_history', 'Read the latest 50 registration and marketplace changes on a monitored domain.', monitored),
    tool('domain_price_history', 'Read up to 100 monitored marketplace price and availability observations.', monitored),
  );
  return tools;
}

export function marketReport(domain, data, compare) {
  if (data?.domain !== domain || !Array.isArray(data.listings) || !Array.isArray(data.checkedMarketplaces)
      || !Array.isArray(data.unreachableMarketplaces)) throw new Error('Invalid marketplace response');
  const providers = [...new Set([...data.checkedMarketplaces, ...data.unreachableMarketplaces])].map(provider => {
    if (data.unreachableMarketplaces.includes(provider)) return { provider, status: 'unknown' };
    const listing = data.listings.find(l => l.marketplace === provider);
    if (!listing) return { provider, status: 'not_listed' };
    const { listingType, currency, price, url } = listing;
    return {
      provider, status: 'listed', listingType: listingType ?? null,
      price: Number.isFinite(price) && price > 0 ? price : null,
      currency: typeof currency === 'string' && /^[A-Z]{3}$/.test(currency) ? currency : null,
      url: typeof url === 'string' && url.startsWith('https://') ? url : null,
    };
  });
  const result = { domain, providers, status: providers.some(p => p.status === 'listed') ? 'listed'
    : providers.length && data.found === false && data.coverageStatus === 'complete'
      && providers.every(p => p.status === 'not_listed') ? 'not_listed' : 'unknown' };
  if (data.directSale) result.directSale = data.directSale;
  if (compare) {
    const fixed = providers.filter(p => p.listingType === 'buy_now' && p.price && p.currency);
    result.fixedPricesByCurrency = Object.fromEntries([...new Set(fixed.map(p => p.currency))]
      .map(currency => [currency, fixed.filter(p => p.currency === currency).sort((a,b) => a.price - b.price)]));
  }
  return result;
}

export class ResearchTools {
  constructor(lookup, token = process.env.DOMAINDETAILS_TOKEN, request = fetch) {
    this.lookup = lookup;
    this.token = token;
    this.request = request;
    this.definitions = researchDefinitions(Boolean(token));
  }

  async account(path) {
    if (!this.token) throw new Error('DOMAINDETAILS_TOKEN is required');
    const response = await this.request('https://api.domaindetails.com/api/' + path, {
      headers: { Accept: 'application/json', Authorization: 'Bearer ' + this.token },
      signal: AbortSignal.timeout(15000), redirect: 'error',
    });
    if (!response.ok) {
      await discard(response);
      throw new Error('Domain Details API returned HTTP ' + response.status);
    }
    const data = await readJson(response);
    if (data === null || typeof data !== 'object' || Array.isArray(data)) throw new Error('Invalid Domain Details API response');
    return data;
  }

  async marketplace(domain) {
    const response = await this.request('https://mcp.domaindetails.com/mcp', {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(20000),
      headers: { Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
        params: { name: 'marketplace_search', arguments: { domain } } }),
    });
    if (!response.ok) {
      await discard(response);
      throw new Error('Marketplace server returned HTTP ' + response.status);
    }
    const body = await readJson(response);
    const message = Array.isArray(body) ? body.find(m => m?.id === 1) : body;
    if (!message || message.error || message.id !== 1 || message.result?.isError) throw new Error('Marketplace search unavailable');
    return message.result?.structuredContent;
  }

  async availability(domain) {
    try {
      const row = await this.lookup.execute({ domain });
      return { domain, method: row.method, available: row.found ? false :
        row.found === false && !row.fallback_error && !row.primary_method_error ? true : null };
    } catch {
      return { domain, available: null };
    }
  }

  async execute(name, input) {
    const args = input ?? {};
    if (typeof args !== 'object' || Array.isArray(args)) throw new Error('Expected an arguments object');
    if (discoveryDefinitions.some(tool => tool.name === name)) {
      const result = await callDiscovery('https://mcp.domaindetails.com', name, args, this.request);
      if (result.isError) throw new Error(plainText(result.content[0]?.text) || 'Domain research failed.');
      return result.structuredContent;
    }
    switch (name) {
      case 'marketplace_check':
      case 'compare_marketplace_prices': {
        const domain = normalizeDomain(args.domain);
        const data = await this.marketplace(domain);
        return marketReport(domain, data, name === 'compare_marketplace_prices');
      }
      case 'check_domain_availability':
        return this.availability(normalizeDomain(args.domain));
      case 'bulk_domain_lookup': {
        if (!Array.isArray(args.domains) || !args.domains.length || args.domains.length > 10)
          throw new Error('Supply 1 to 10 domains');
        const names = [...new Set(args.domains.map(normalizeDomain))];
        const results = [];
        for (let i = 0; i < names.length; i += 2)
          results.push(...await Promise.all(names.slice(i, i + 2).map(d => this.availability(d))));
        return { results };
      }
      case 'list_monitored_domains': {
        const data = await this.account('monitored-domains');
        if (!Array.isArray(data.domains)) throw new Error('Invalid Domain Details API response');
        return { domains: data.domains.map(({ id, domain, last_checked, last_changed, paused, expiration_date }) =>
          ({ id, domain, last_checked, last_changed, paused, expiration_date })) };
      }
      case 'domain_price_history':
      case 'domain_change_history': {
        const id = args.domain_id;
        if (!Number.isSafeInteger(id) || id < 1) throw new Error('Expected a positive monitored domain ID');
        if (name === 'domain_price_history') return this.account('aftermarket-monitor/' + id + '/price-series?limit=100');
        const data = await this.account('domain-history/' + id + '?changesOnly=true&limit=50');
        if (!Array.isArray(data.history)) throw new Error('Invalid Domain Details API response');
        return { history: data.history.map(({ lookupTime, changes }) => ({ lookupTime, changes })) };
      }
      default: throw new Error('Unknown tool: ' + name);
    }
  }
}
