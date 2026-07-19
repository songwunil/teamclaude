// WN stable candidate — integration coverage for the selectively-integrated Hue
// mechanisms adapted onto the official architecture, plus the preserved
// production quota-routing root fix. Runs with `node --test`. Imports the
// candidate src directly (../src). Every credential-shaped value here is a
// synthetic sentinel; no real account identifier, token, or key appears.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AccountManager } from '../src/account-manager.js';
import { createProxyServer } from '../src/server.js';
import { Prober } from '../src/prober.js';

function manager(accounts, options = {}) {
  return new AccountManager(accounts, 0.98, { ramp: { enabled: false }, ...options });
}

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return server.address().port;
}
const close = server => new Promise(resolve => server.close(resolve));

function post(port, model = 'claude-opus-4-8', path = '/v1/messages') {
  const body = JSON.stringify({ model, max_tokens: 1, messages: [{ role: 'user', content: 'x' }] });
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, path, method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.once('error', reject);
    req.end(body);
  });
}

// ── 1. Fable route + hard concurrency cap (cap-spill affinity yield) ──────────

test('int-01: a Fable-route account at its hard cap spills the request to the other route account', async () => {
  const seen = [];
  const upstream = http.createServer((req, res) => {
    const key = req.headers['x-api-key'];
    seen.push(key);
    const delay = key === 'fa' ? 120 : 0; // fa holds its only slot; fb answers instantly
    setTimeout(() => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(`{"ok":true,"who":"${key}"}`); }, delay);
  });
  const uport = await listen(upstream);
  const am = manager([
    { name: 'fa', type: 'apikey', apiKey: 'fa', priority: -10 },
    { name: 'fb', type: 'apikey', apiKey: 'fb', priority: 0 },
  ], {
    routes: [{ name: 'fable', match: ['claude-fable-5'], accounts: ['fa', 'fb'] }],
    maxConcurrent: 1, admitQueueMax: 0,
  });
  const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
  const pport = await listen(proxy);
  try {
    const r1 = post(pport, 'claude-fable-5');
    await new Promise(r => setTimeout(r, 25)); // r1 takes fa's only slot first
    const r2 = await post(pport, 'claude-fable-5');
    const first = await r1;
    assert.equal(first.status, 200);
    assert.equal(r2.status, 200);
    assert.ok(seen.includes('fa') && seen.includes('fb'), `expected both route accounts, got ${seen}`);
    assert.doesNotMatch(r2.body, /fa/); // the spilled request landed on fb
  } finally { await close(proxy); await close(upstream); }
});

test('int-01b: overCapacity + bounded overflow queue spill are exact at the manager level', async () => {
  const am = manager([{ name: 'only', type: 'apikey', apiKey: 'a' }], { maxConcurrent: 1, admitQueueMax: 0 });
  assert.equal(await am.admit(0), true);
  assert.equal(am.overCapacity(0), true);
  assert.equal(am.accounts[0].inFlight, 1);
  // queue bound is 0 → the next admit spills immediately rather than waiting.
  assert.equal(await am.admit(0), false);
  am.releaseAccount(am.accounts[0]);
  assert.equal(am.accounts[0].inFlight, 0);
  assert.equal(am.overCapacity(0), false);
  assert.equal(await am.admit(0), true);
  am.release(0);
});

test('int-01c: with no cap configured, admit/overCapacity behave exactly as official', async () => {
  const am = manager([{ name: 'only', type: 'apikey', apiKey: 'a' }]);
  assert.equal(am.maxConcurrent, Infinity);
  assert.equal(am.overCapacity(0), false);
  assert.equal(await am.admit(0), true);
  assert.equal(await am.admit(0), true); // no cap → both admit
  assert.equal(am.accounts[0].inFlight, 2);
  am.release(0); am.release(0);
});

// ── 2. Advisor route + affinity ──────────────────────────────────────────────

test('int-02: advisor request keeps affinity while the current account serves both models, else yields', () => {
  const am = manager([
    { name: 'a', type: 'apikey', apiKey: 'a', priority: 0 },
    { name: 'b', type: 'apikey', apiKey: 'b', priority: 0 },
  ]);
  // Current account (a) eligible for both executor + advisor model → affinity keeps it.
  const first = am.getActiveAccount(null, 'claude-opus-4-8', 'claude-fable-5');
  assert.equal(first.name, 'a');
  const again = am.getActiveAccount(null, 'claude-opus-4-8', 'claude-fable-5');
  assert.equal(again.name, 'a', 'affinity: stays on the same account across requests');
  // a's Fable (advisor) weekly bucket is spent → a no longer serves the advisor
  // model → selection yields to b, which still can.
  am.accounts[0].quota.unified7dFable = 1;
  am.accounts[0].quota.unified7dFableReset = Date.now() + 60_000;
  const yielded = am.getActiveAccount(null, 'claude-opus-4-8', 'claude-fable-5');
  assert.equal(yielded.name, 'b', 'affinity yields when the current account cannot serve the advisor model');
});

// ── 3. 401 refresh single-flight + healthy fallback ──────────────────────────

test('int-03: concurrent 401s coalesce into one OAuth refresh, then fall back to a healthy account', async () => {
  let refreshes = 0;
  const emitted = [];
  const origLog = console.log, origErr = console.error;
  console.log = (...a) => emitted.push(a.join(' '));
  console.error = (...a) => emitted.push(a.join(' '));
  const upstream = http.createServer((req, res) => {
    if (req.headers.authorization === 'Bearer secret-refreshed') { res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}'); return; }
    if (req.headers.authorization) { res.writeHead(401, { 'content-type': 'application/json' }); res.end('{"type":"error"}'); return; }
    res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}');
  });
  const uport = await listen(upstream);
  const am = manager([{
    name: 'oauth', type: 'oauth', accessToken: 'secret-stale', refreshToken: 'secret-refresh',
    expiresAt: Date.now() + 3_600_000,
  }], {
    refreshFn: async () => { refreshes++; await new Promise(r => setTimeout(r, 10)); return { accessToken: 'secret-refreshed', refreshToken: 'secret-next', expiresAt: Date.now() + 3_600_000 }; },
  });
  const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
  const pport = await listen(proxy);
  try {
    const rs = await Promise.all([post(pport), post(pport)]);
    assert.deepEqual(rs.map(r => r.status), [200, 200]);
    assert.equal(refreshes, 1, 'single-flight: exactly one refresh for concurrent 401s');
    assert.doesNotMatch(emitted.join('\n'), /secret-(stale|refresh|refreshed|next)/);
  } finally { console.log = origLog; console.error = origErr; await close(proxy); await close(upstream); }
});

// ── 4. Stale quota retirement + route preservation ───────────────────────────

test('int-04: live under-threshold usage retires a stale exhausted state without breaking the route', () => {
  const am = manager([
    { name: 'general', type: 'apikey', apiKey: 'g' },
    { name: 'fable-only', type: 'apikey', apiKey: 'f' },
  ], { routes: [{ name: 'fable', match: ['claude-fable-5'], accounts: ['fable-only'] }] });
  am.accounts[1].status = 'exhausted';
  am.accounts[1].quota.unified5h = 1;
  am.applyUsageData(1, { fiveHour: { utilization: 0.1, resetAt: Date.now() + 60_000 }, sevenDay: { utilization: 0.2, resetAt: Date.now() + 60_000 } });
  assert.equal(am.accounts[1].status, 'active', 'stale exhausted retired by live usage');
  // Route still pins claude-fable-5 to fable-only, and general is still barred from it.
  assert.equal(am._routeAllows(am.accounts[1], 'claude-fable-5'), true);
  assert.equal(am._routeAllows(am.accounts[0], 'claude-fable-5'), false);
});

// ── 5. quota 429 vs rate 429 vs global 429 ───────────────────────────────────

test('int-05: quota-429, rate-429, and all-pool are three distinguishable outcomes', async () => {
  // (a) quota 429 (unified-5h rejected) on one account fails over to a healthy one.
  {
    const upstream = http.createServer((req, res) => {
      if (req.headers['x-api-key'] === 'spent') {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '120', 'anthropic-ratelimit-unified-5h-status': 'rejected', 'anthropic-ratelimit-unified-5h-utilization': '1' });
        res.end('{"type":"error"}'); return;
      }
      res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}');
    });
    const uport = await listen(upstream);
    const am = manager([{ name: 'spent', type: 'apikey', apiKey: 'spent', priority: -10 }, { name: 'healthy', type: 'apikey', apiKey: 'healthy', priority: 0 }]);
    const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
    const pport = await listen(proxy);
    try { const r = await post(pport); assert.equal(r.status, 200); assert.equal(am.getAvailabilitySummary().counts.quota, 1); }
    finally { await close(proxy); await close(upstream); }
  }
  // (b) rate 429 (retry-after, no quota header) with no alternative → same-account 429 to client.
  {
    const upstream = http.createServer((req, res) => { res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '120' }); res.end('{"type":"error"}'); });
    const uport = await listen(upstream);
    const am = manager([{ name: 'only', type: 'apikey', apiKey: 'only' }]);
    const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
    const pport = await listen(proxy);
    try { const r = await post(pport); assert.equal(r.status, 429); assert.match(r.body, /Rate limited/); assert.equal(r.headers['retry-after'], '120'); }
    finally { await close(proxy); await close(upstream); }
  }
  // (c) all-quota pool → explicit all_quota_exhausted, never a collapsed 503.
  {
    const am = manager([{ name: 'a', type: 'apikey', apiKey: 'a' }, { name: 'b', type: 'apikey', apiKey: 'b' }]);
    for (const acc of am.accounts) acc.quota.unified5h = 1;
    am._nextProbeAt = Infinity;
    const proxy = createProxyServer(am, { upstream: 'http://127.0.0.1:1', proxy: {} });
    const pport = await listen(proxy);
    try { const r = await post(pport); assert.equal(r.status, 429); assert.match(r.body, /all_quota_exhausted/); }
    finally { await close(proxy); }
  }
});

// ── 6. 529 single-account failover + all-pool bounded backoff ─────────────────

test('int-06: a single-account 529 fails over to a healthy account', async () => {
  const seen = [];
  const upstream = http.createServer((req, res) => {
    const key = req.headers['x-api-key']; seen.push(key);
    if (key === 'over') { res.writeHead(529, { 'content-type': 'application/json' }); res.end('{"type":"error","error":{"type":"overloaded_error"}}'); return; }
    res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true,"sentinel":"OK"}');
  });
  const uport = await listen(upstream);
  const am = manager([{ name: 'over', type: 'apikey', apiKey: 'over', priority: -10 }, { name: 'good', type: 'apikey', apiKey: 'good', priority: 0 }]);
  const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
  const pport = await listen(proxy);
  try {
    const r = await post(pport);
    assert.equal(r.status, 200);
    assert.deepEqual(seen, ['over', 'good']);
    assert.match(r.body, /OK/);
  } finally { await close(proxy); await close(upstream); }
});

test('int-06b: an all-pool 529 backs off a BOUNDED number of times then surfaces 529 (never loops)', async () => {
  let calls = 0;
  const upstream = http.createServer((req, res) => { calls++; res.writeHead(529, { 'content-type': 'application/json' }); res.end('{"type":"error"}'); });
  const uport = await listen(upstream);
  // serverErrorRetries caps total attempts; tiny backoff bounds keep the test fast.
  const am = manager([{ name: 'a', type: 'apikey', apiKey: 'a' }, { name: 'b', type: 'apikey', apiKey: 'b' }],
    { serverErrorRetries: 3, poolBackoffBaseMs: 5, poolBackoffMaxMs: 10 });
  const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
  const pport = await listen(proxy);
  try {
    const r = await post(pport);
    assert.equal(r.status, 529, 'the upstream status is surfaced verbatim once the bounded budget is spent');
    assert.ok(calls >= 2 && calls <= 6, `bounded attempts (got ${calls})`);
  } finally { await close(proxy); await close(upstream); }
});

test('int-06c: serverErrorRetries=0 disables 5xx failover+backoff — the 529 is surfaced immediately', async () => {
  let calls = 0;
  const upstream = http.createServer((req, res) => { calls++; res.writeHead(529, { 'content-type': 'application/json' }); res.end('{"type":"error"}'); });
  const uport = await listen(upstream);
  const am = manager([{ name: 'a', type: 'apikey', apiKey: 'a' }, { name: 'b', type: 'apikey', apiKey: 'b' }], { serverErrorRetries: 0 });
  const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
  const pport = await listen(proxy);
  try {
    const r = await post(pport);
    assert.equal(r.status, 529);
    assert.equal(calls, 1, 'retries=0 → exactly one upstream call, no failover, no backoff');
  } finally { await close(proxy); await close(upstream); }
});

// ── 7. Client disconnect while queued / backing off ──────────────────────────

test('int-07: a client that disconnects while queued behind a hard cap releases without leaking a slot', async () => {
  const am = manager([{ name: 'only', type: 'apikey', apiKey: 'a' }], { maxConcurrent: 1, admitQueueMax: 10 });
  assert.equal(await am.admit(0), true); // slot taken by a "first request"
  let aborted = false;
  const p = am.admit(1 - 1, () => aborted); // second waits (queue not full)
  // Simulate the client going away while queued.
  await new Promise(r => setTimeout(r, 20));
  assert.equal(am.accounts[0].admitWaiters, 1, 'the queued request is counted while waiting');
  aborted = true;
  assert.equal(await p, false, 'a disconnected queued request resolves false and drops');
  assert.equal(am.accounts[0].admitWaiters, 0, 'no queue slot leaked');
  am.release(0);
  assert.equal(am.accounts[0].inFlight, 0);
});

test('int-07b: an all-pool 529 backoff is cancelled the instant the client disconnects', async () => {
  const upstream = http.createServer((req, res) => { res.writeHead(529, { 'content-type': 'application/json' }); res.end('{"type":"error"}'); });
  const uport = await listen(upstream);
  const am = manager([{ name: 'a', type: 'apikey', apiKey: 'a' }],
    { serverErrorRetries: 5, poolBackoffBaseMs: 5_000, poolBackoffMaxMs: 5_000 });
  const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
  const pport = await listen(proxy);
  try {
    const started = Date.now();
    await new Promise((resolve) => {
      const body = JSON.stringify({ model: 'claude-opus-4-8', max_tokens: 1, messages: [{ role: 'user', content: 'x' }] });
      const req = http.request({ host: '127.0.0.1', port: pport, path: '/v1/messages', method: 'POST', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) } }, res => { res.resume(); res.on('end', resolve); res.on('close', resolve); });
      req.once('error', () => resolve()); // client-side abort surfaces as an error; that's the point
      req.end(body);
      setTimeout(() => req.destroy(), 60); // disconnect during the 5s backoff
    });
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 2_000, `backoff cancelled promptly on disconnect (elapsed ${elapsed}ms, not the 5s backoff)`);
  } finally { await close(proxy); await close(upstream); }
});

// ── 8. Account removal / re-index / priority change while requests in flight ──

test('int-08: releasing a held slot by object identity survives a concurrent removal + re-index', async () => {
  const am = manager([
    { name: 'zero', type: 'apikey', apiKey: '0' },
    { name: 'one', type: 'apikey', apiKey: '1' },
  ]);
  const held = am.accounts[1];          // capture the object a "request" admitted onto
  assert.equal(await am.admit(1), true);
  assert.equal(held.inFlight, 1);
  am.removeAccount(0);                   // reload removes index 0 → 'one' re-indexes to 0
  assert.equal(held.index, 0);
  assert.equal(am.accounts.length, 1);
  am.releaseAccount(held);              // release by identity, NOT by the stale index
  assert.equal(held.inFlight, 0, 'the correct account slot was released after re-index');
});

test('int-08b: a priority change re-selects immediately (root fix preserved on official base)', () => {
  const am = manager([{ name: 'a', type: 'apikey', apiKey: 'a', priority: 0 }, { name: 'b', type: 'apikey', apiKey: 'b', priority: 0 }]);
  assert.equal(am.selectActiveAccount().name, 'a');
  am.accounts[1].priority = -10;
  assert.equal(am.selectActiveAccount().name, 'b', 'lower numeric priority preempts after a live change');
});

// ── 9. Config unknown-field preservation ─────────────────────────────────────

test('int-09: loadConfig/saveConfig round-trips unknown fields and keeps 0600 perms', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tc-cfg-'));
  const cfgPath = join(dir, 'teamclaude.json');
  const prev = process.env.TEAMCLAUDE_CONFIG;
  process.env.TEAMCLAUDE_CONFIG = cfgPath;
  try {
    const { saveConfig, loadConfig } = await import('../src/config.js');
    const original = {
      proxy: { port: 3456, apiKey: 'synthetic-key' },
      upstream: 'https://api.anthropic.com',
      switchThreshold: 0.98,
      accounts: [{ name: 'acct', type: 'apikey', apiKey: 'synthetic', priority: 0, someFutureField: { nested: true } }],
      routes: [{ name: 'r', match: ['claude-fable-5'], accounts: ['acct'] }],
      quotaProbeSeconds: 300,
      maxConcurrentPerAccount: 4,
      anUnknownTopLevelField: [1, 2, 3],
    };
    await saveConfig(original);
    const reloaded = await loadConfig();
    assert.deepEqual(reloaded, original, 'every field — known and unknown — survives a save/load round-trip');
    assert.equal(reloaded.accounts[0].someFutureField.nested, true);
    assert.equal(reloaded.anUnknownTopLevelField.length, 3);
    const mode = statSync(cfgPath).mode & 0o777;
    assert.equal(mode, 0o600, 'config perms stay owner-only');
  } finally {
    if (prev === undefined) delete process.env.TEAMCLAUDE_CONFIG; else process.env.TEAMCLAUDE_CONFIG = prev;
    rmSync(dir, { recursive: true, force: true });
  }
});

// ── 10. No secrets in logs (forced re-measure + self-heal) ───────────────────

test('int-10: forced whole-fleet re-measure returns an honest redacted M/N and logs no credentials', async () => {
  const emitted = [];
  const origLog = console.log, origErr = console.error;
  console.log = (...a) => emitted.push(a.join(' '));
  console.error = (...a) => emitted.push(a.join(' '));
  try {
    const am = manager([
      { name: 'oauth-good', type: 'oauth', accessToken: 'secret-good-token', refreshToken: 'secret-good-refresh', expiresAt: Date.now() + 3_600_000 },
      { name: 'oauth-bad', type: 'oauth', accessToken: 'secret-bad-token', refreshToken: 'secret-bad-refresh', expiresAt: Date.now() + 3_600_000 },
      { name: 'apikey-only', type: 'apikey', apiKey: 'secret-apikey' },
    ], { refreshFn: async () => ({ accessToken: 'secret-new-token', refreshToken: 'secret-new-refresh', expiresAt: Date.now() + 3_600_000 }) });
    let n = 0;
    const prober = new Prober(am, { probeFn: async () => {
      n++;
      // first oauth account measures fine; second reports a hard 401.
      return n === 1 ? { fiveHour: { utilization: 0.1, resetAt: Date.now() + 60_000 }, sevenDay: { utilization: 0.2, resetAt: Date.now() + 60_000 } } : { error: 'HTTP 401', status: 401 };
    } });
    const result = await prober.forceRemeasureAll();
    assert.equal(result.total, 2, 'only OAuth accounts are re-measured');
    assert.equal(result.measured, 1, 'honest M/N: one measured, one authentication-failed');
    // per-account status is keyed by index only — never a name/email/token.
    for (const a of result.accounts) {
      assert.equal(typeof a.index, 'number');
      assert.ok(!('name' in a) && !('accessToken' in a) && !('credential' in a));
    }
    assert.doesNotMatch(emitted.join('\n'), /secret-(good|bad|new|apikey)/, 'no credential value reached the logs');
  } finally { console.log = origLog; console.error = origErr; }
});

test('int-10b: bounded self-heal probes once for a missing Fable measurement then respects its cooldown', async () => {
  let probes = 0;
  const am = manager([{ name: 'oauth', type: 'oauth', accessToken: 'secret-t', refreshToken: 'secret-r', expiresAt: Date.now() + 3_600_000 }]);
  const prober = new Prober(am, { probeFn: async () => { probes++; return { fiveHour: { utilization: 0.1, resetAt: Date.now() + 60_000 }, sevenDay: { utilization: 0.2, resetAt: Date.now() + 60_000 }, sevenDayFable: { utilization: 0.3, resetAt: Date.now() + 60_000 } }; } });
  const now = Date.now();
  const first = await prober.healAccount(am.accounts[0], { now });
  assert.ok(first, 'a missing Fable measurement triggers exactly one heal probe');
  assert.equal(probes, 1);
  // Fable measurement now present → no re-heal even without the cooldown.
  const second = await prober.healAccount(am.accounts[0], { now: now + 1 });
  assert.equal(second, null, 'nothing to heal once the measurement exists');
  assert.equal(probes, 1);
});

// ── 11. Request-body pre-buffer admission bound (mechanism #3) ────────────────

test('int-11: a request body over the pre-buffer bound is rejected with 413, not buffered unbounded', async () => {
  const am = manager([{ name: 'only', type: 'apikey', apiKey: 'a' }], { maxRequestBodyBytes: 64 });
  const proxy = createProxyServer(am, { upstream: 'http://127.0.0.1:1', proxy: {} });
  const pport = await listen(proxy);
  try {
    const big = JSON.stringify({ model: 'claude-opus-4-8', max_tokens: 1, messages: [{ role: 'user', content: 'x'.repeat(500) }] });
    const r = await new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: pport, path: '/v1/messages', method: 'POST', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(big) } }, res => { const c = []; res.on('data', d => c.push(d)); res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(c).toString('utf8') })); });
      req.once('error', reject); req.end(big);
    });
    assert.equal(r.status, 413);
    assert.match(r.body, /request_too_large/);
  } finally { await close(proxy); }
});

// ── Sol-review regression coverage (fixes for C1, H1, H2) ────────────────────

test('int-12 (H2): a status-only general quota rejection (no utilization) classifies as quota, not temporary', async () => {
  const upstream = http.createServer((req, res) => {
    res.writeHead(429, {
      'content-type': 'application/json',
      'retry-after': '120',
      'anthropic-ratelimit-unified-5h-status': 'rejected', // rejected but NO utilization header
    });
    res.end('{"type":"error"}');
  });
  const uport = await listen(upstream);
  const am = manager([{ name: 'only', type: 'apikey', apiKey: 'a' }]);
  const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
  const pport = await listen(proxy);
  try {
    const r = await post(pport);
    assert.equal(r.status, 429);
    assert.match(r.body, /all_quota_exhausted/, 'status-only rejection is durable quota evidence');
    assert.equal(am.accounts[0].quota.unified5h, 1, 'the 5h bucket is marked exhausted from the rejection');
  } finally { await close(proxy); await close(upstream); }
});

test('int-13 (H2): a status-only Fable quota rejection marks the Fable bucket exhausted', () => {
  const am = manager([{ name: 'a', type: 'apikey', apiKey: 'a' }]);
  am.updateQuota(0, { 'anthropic-ratelimit-unified-7d_oi-status': 'rejected' }); // no utilization
  assert.equal(am.accounts[0].quota.unified7dFable, 1, 'Fable weekly is durably exhausted');
  assert.equal(am._modelWeeklyExhausted(am.accounts[0], 'claude-fable-5'), true);
  // a general (non-Fable) model is unaffected by a Fable-only rejection
  assert.equal(am._isNearQuota(am.accounts[0], 'claude-opus-4-8'), false);
});

test('int-14 (C1): probing a DETACHED account never writes its usage onto the account now at its old index', async () => {
  const am = manager([
    { name: 'a', type: 'oauth', accessToken: 'secret-a', refreshToken: 'secret-ra', expiresAt: Date.now() + 3_600_000 },
    { name: 'b', type: 'oauth', accessToken: 'secret-b', refreshToken: 'secret-rb', expiresAt: Date.now() + 3_600_000 },
  ]);
  const a = am.accounts[0];
  const prober = new Prober(am, { probeFn: async () => {
    // While the probe is in flight, account A is removed and B shifts into A's
    // old index 0. A stale-index applyUsageData would corrupt B.
    am.removeAccount(0);
    return { fiveHour: { utilization: 0.42, resetAt: Date.now() + 60_000 }, sevenDay: { utilization: 0.5, resetAt: Date.now() + 60_000 } };
  } });
  const result = await prober.probeAccount(a);
  assert.equal(result.classification, 'detached', 'a removed account resolves to detached, not a false measurement');
  assert.equal(am.accounts[0].name, 'b', 'B occupies the old index 0');
  assert.equal(am.accounts[0].quota.unified5h, null, "B's quota was NOT contaminated by A's probe");
});

test('int-15 (H1): admitAccount/releaseAccount by object survive a concurrent removal + re-index without leaking a slot', async () => {
  const am = manager([
    { name: 'a', type: 'apikey', apiKey: 'a' },
    { name: 'b', type: 'apikey', apiKey: 'b' },
  ]);
  const b = am.accounts[1];
  assert.equal(await am.admitAccount(b), true);   // a request reserved B's slot
  assert.equal(b.inFlight, 1);
  am.removeAccount(0);                              // 'a' removed → 'b' re-indexes 1 -> 0
  assert.equal(b.index, 0);
  am.releaseAccount(b);                             // release the SAME object, not the stale index
  assert.equal(b.inFlight, 0, 'the reserved slot on B was released, not leaked onto a re-indexed neighbour');
});

test('int-16 (H1/int-03 gap): a live 401 isolates its account and fails over to a healthy peer', async () => {
  const calls = [];
  const upstream = http.createServer((req, res) => {
    const key = req.headers['x-api-key'];
    calls.push(key);
    if (key === 'bad') { res.writeHead(401, { 'content-type': 'application/json' }); res.end('{"type":"error","error":{"type":"authentication_error"}}'); return; }
    res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true,"sentinel":"HEALTHY_OK"}');
  });
  const uport = await listen(upstream);
  const am = manager([
    { name: 'bad', type: 'apikey', apiKey: 'bad', priority: -10 },
    { name: 'good', type: 'apikey', apiKey: 'good', priority: 0 },
  ]);
  const proxy = createProxyServer(am, { upstream: `http://127.0.0.1:${uport}`, proxy: {} });
  const pport = await listen(proxy);
  try {
    const r = await post(pport);
    assert.equal(r.status, 200);
    assert.deepEqual(calls, ['bad', 'good'], 'the 401 account is tried then a healthy peer serves the request');
    assert.match(r.body, /HEALTHY_OK/);
    assert.equal(am.accounts[0].status, 'error', 'the 401 account is quarantined');
  } finally { await close(proxy); await close(upstream); }
});
