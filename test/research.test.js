import assert from 'node:assert/strict';
import test from 'node:test';
import { marketReport, ResearchTools } from '../src/tools/research.js';

const domain = 'example.com';
const record = (price, currency, listingType = 'buy_now') => ({ success: true, listing: { domain, price, currency, listingType } });
const listings = { sedo: record(90, 'USD'), atom: record(70, 'USD'), dynadot: record(10, 'EUR'),
  afternic: record(1, 'USD', 'auction'), unpriced: record(0, 'USD'), stale: record(2, 'USD') };
const data = {domain, checkedMarketplaces:Object.keys(listings), unreachableMarketplaces:['stale'],
  listings:Object.entries(listings).map(([marketplace,row])=>({marketplace,...row.listing}))};

test('separate currencies, ignore bids, stale amounts and zero', () => {
  const r = marketReport(domain, data, true);
  assert.deepEqual(r.fixedPricesByCurrency.USD.map(p => p.price), [70,90]);
  assert.equal(r.fixedPricesByCurrency.EUR.length, 1);
  assert.equal(r.providers.at(-1).status, 'unknown');
  assert.equal(marketReport(domain, {domain,checkedMarketplaces:['a'],unreachableMarketplaces:['b'],listings:[]}).status,'unknown');
  assert.throws(() => marketReport('other.com', data));
});

test('bulk lookup preserves failure and order, validates before querying and coalesces duplicates', async () => {
  const tools = new ResearchTools({ execute: async ({domain}) => {
    if (domain === 'error.com') throw Error();
    return { found: domain === 'example.com' };
  } }, '');
  const r = await tools.execute('bulk_domain_lookup', {domains:['EXAMPLE.com','error.com','example.com','another.com']});
  assert.deepEqual(r.results.map(row => row.available), [false,null,true]);
  await assert.rejects(tools.execute('bulk_domain_lookup', {domains:Array(11).fill(domain)}));
  await assert.rejects(tools.execute('list_monitored_domains'));
  assert.ok(!tools.definitions.some(d => d.name === 'list_monitored_domains'));
});

test('bearer is sent only to account routes and account responses omit notes and raw snapshots', async () => {
  const calls = [];
  const tools = new ResearchTools({}, 'synthetic', async (url, opts) => {
    calls.push({url,opts});
    if (opts.method === 'POST') return Response.json({id:1,result:{structuredContent:data}});
    return Response.json({ ...data, domains:[{id:1,domain,notes:'private'}], history:[{changes:[],raw:'private'}] });
  });
  await tools.execute('marketplace_check', { domain });
  assert.equal(calls[0].opts.headers.Authorization, undefined);
  for (const name of ['list_monitored_domains','domain_change_history','domain_price_history']) {
    const r = await tools.execute(name, {domain_id:1});
    if (name !== 'domain_price_history') assert.ok(!JSON.stringify(r).includes('private'));
    assert.equal(calls.at(-1).opts.headers.Authorization, 'Bearer synthetic');
    assert.equal(calls.at(-1).opts.redirect, 'error');
  }
  assert.match(calls.at(-1).url,/aftermarket-monitor\/1\/price-series/);
  await assert.rejects(tools.execute('domain_change_history', {domain_id:'a/b'}));
});
