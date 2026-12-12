import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSaleRecords, forSale } from '../src/for-sale.js';

test('strict single DNS strings and case-sensitive versions', () => {
  for (const rr of [['v=FORSALE1;', 'fval=USD5'], ['v=forsale1;'], ['v=FORSALE1'], ['v=FORSALE1;' + 'ü'.repeat(123)]]) {
    assert.equal(parseSaleRecords([rr]).status, 'no_signal');
  }
  for (const tag of ['', 'future=1', 'fval=usd1', 'furi=https://example.com', 'ftxt=ignore me']) {
    assert.deepEqual(parseSaleRecords([['v=FORSALE1;' + tag]]), { status: 'advertised', prices: [] });
  }
});

test('accept multiple asking prices, preserving precision and ignoring duplicates', () => {
  const usd = ['v=FORSALE1;fval=USD17'];
  assert.deepEqual(parseSaleRecords([usd, usd, ['v=FORSALE1;fval=BTC0.00010']]).prices,
    [{ currency: 'USD', amount: '17' }, { currency: 'BTC', amount: '0.00010' }]);
});

test('query only the exact domain and keep failures distinct', async () => {
  const queries = [];
  const resolver = { resolveTxt: async name => { queries.push(name); return [['v=FORSALE1;']]; } };
  assert.equal((await forSale('Bücher.de.', resolver)).status, 'advertised');
  assert.equal((await forSale('example.arpa', resolver)).status, 'out_of_scope');
  await assert.rejects(forSale('example.com/path', resolver));
  assert.deepEqual(queries, ['_for-sale.xn--bcher-kva.de']);
  for (const [code, status] of [['ENOTFOUND', 'no_signal'], ['ENODATA', 'no_signal'], ['ETIMEOUT', 'unknown']]) {
    const failing = { resolveTxt: async () => { throw Object.assign(new Error(), { code }); } };
    assert.equal((await forSale('example.com', failing)).status, status);
  }
});
