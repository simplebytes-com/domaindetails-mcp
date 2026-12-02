import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { once } from 'node:events';

for (const entry of [['build/mcp-server.js'], ['build/cli.js', '--mcp']]) {
  for (const scenario of ['rdap-found', 'fallback-found', 'rdap-error', 'missing', 'whois-outage', 'whois-empty', 'whois-diagnostic', 'both-error']) {
    test(`${entry.join(' ')}: ${scenario} keeps stdout protocol-only`, { timeout: 10000 }, async () => {
      const child = spawn(process.execPath, ['--import', './test/fixtures/mock-fetch.js', ...entry], {
        cwd: new URL('..', import.meta.url),
        env: { ...process.env, LOOKUP_TEST_SCENARIO: scenario },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      const lines = [], pending = new Map(), invalid = [];
      let stderr = '';
      child.stderr.on('data', data => { stderr += data; });
      createInterface({ input: child.stdout }).on('line', line => {
        lines.push(line);
        try {
          const response = JSON.parse(line);
          pending.get(response.id)?.(response);
        } catch { invalid.push(line); }
      });
      const send = (method, params, id) => {
        const response = new Promise(resolve => pending.set(id, resolve));
        child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params, id }) + '\n');
        return response;
      };
      const watchdog = setTimeout(() => child.kill('SIGKILL'), 7000);
      try {
        const initialized = await send('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'synthetic-audit', version: '1' } }, 1);
        assert.ok(initialized.result.serverInfo);
        child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
        const listed = await send('tools/list', {}, 2);
        assert.equal(listed.result.tools[0].name, 'domain_lookup');
        const called = await send('tools/call', { name: 'domain_lookup', arguments: { domain: 'example.com' } }, 3);
        if (scenario === 'both-error') {
          assert.equal(called.result.isError, true);
          assert.match(called.result.content[0].text, /Both RDAP and WHOIS lookups failed/);
        } else {
          const result = JSON.parse(called.result.content[0].text);
          const negative = ['missing', 'whois-outage', 'whois-empty', 'whois-diagnostic'].includes(scenario);
          assert.equal(result.found, !negative);
          if (scenario.startsWith('whois-')) assert.ok(result.fallback_error);
          if (scenario === 'missing') assert.equal(result.lookup_status, 'not_found');
        }
        const exit = once(child, 'exit');
        child.stdin.end();
        const [code] = await exit;
        assert.equal(code, 0);
        assert.deepEqual(invalid, []);
        assert.equal(lines.length, 3, 'one response per request, no duplicate servers');
        assert.equal((stderr.match(/running on stdio/g) || []).length, 1);
        if (!['rdap-found'].includes(scenario)) assert.match(stderr, /Primary method/);
      } finally {
        clearTimeout(watchdog);
        child.kill();
      }
    });
  }
}
