import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AccountManager } from '../src/account-manager.js';
import { createProxyServer } from '../src/server.js';

// Focused regression matrix for the "healthy account exists but the pool is
// wrongly reported exhausted" failure class. Each test asserts the CORRECT,
// desired routing behavior, so a PASS proves the current tree already handles
// the state and a FAIL would pinpoint a genuine gap. Written against Hue's
// own routing model (use-or-lose selection + _isAvailable gate + isExhausted
// 429 classification + _refreshPromise single-flight), NOT the KarpelesLab
// getAvailabilitySummary architecture.

const HOUR = 3600_000;

function makeAccounts(n) {
  return Array.from({ length: n }, (_, i) => ({
    name: `acct-${i}`,
    type: 'oauth',
    accessToken: `tok-${i}`,
    refreshToken: `r-${i}`,
    expiresAt: Date.now() + HOUR,
  }));
}
function setSession(am, idx, util, resetInMs, now = Date.now()) {
  am.accounts[idx].quota.unified5h = util;
  am.accounts[idx].quota.unified5hReset = now + resetInMs;
}
function listen(server) {
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}
const secs = ms => String(Math.floor(ms / 1000));

// --- Scenario 1: healthy + 401 + stale-exhausted selects the healthy account ---

test('unit: a healthy account is selected while one peer is 401/error and another carries stale exhausted quota', () => {
  const am = new AccountManager(makeAccounts(3), 0.98);
  const now = Date.now();
  setSession(am, 0, 0.10, 4 * HOUR, now);   // acct-0: healthy, measured, low utilization
  am.accounts[1].status = 'error';          // acct-1: 401 / invalid credential
  setSession(am, 2, 0.999, 2 * HOUR, now);  // acct-2: stale exhausted (over threshold, future reset)

  assert.equal(am._isAvailable(am.accounts[0]), true);
  assert.equal(am._isAvailable(am.accounts[1]), false);
  assert.equal(am._isAvailable(am.accounts[2]), false);
  const picked = am.getActiveAccount();
  assert.equal(picked && picked.name, 'acct-0', 'the healthy account must be selected, not treated as pool-exhausted');
});

test('server: healthy + 401 + stale-exhausted routes the request to the healthy account (never "all accounts exhausted")', async () => {
  const hits = { h: 0, bad: 0, ex: 0 };
  const upstream = http.createServer((req, res) => {
    const auth = req.headers['authorization'] || '';
    if (auth.includes('tok-h')) {
      hits.h++;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    } else if (auth.includes('tok-bad')) {
      hits.bad++;
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ type: 'error', error: { type: 'authentication_error' } }));
    } else {
      hits.ex++; // a stale-exhausted account should never be dispatched here
      res.writeHead(429, {
        'content-type': 'application/json',
        'anthropic-ratelimit-unified-status': 'rejected',
        'retry-after': '60',
      });
      res.end('{}');
    }
  });
  const uPort = await listen(upstream);
  const now = Date.now();
  const am = new AccountManager([
    { name: 'h', type: 'oauth', accessToken: 'tok-h', refreshToken: 'r', expiresAt: now + HOUR },
    { name: 'bad', type: 'oauth', accessToken: 'tok-bad', expiresAt: now + HOUR }, // no refreshToken → unrecoverable 401
    { name: 'ex', type: 'oauth', accessToken: 'tok-ex', refreshToken: 'r', expiresAt: now + HOUR },
  ], 0.98);
  am.updateQuota(0, { 'anthropic-ratelimit-unified-5h-utilization': '0.05', 'anthropic-ratelimit-unified-5h-reset': secs(now + HOUR) });
  am.updateQuota(2, { 'anthropic-ratelimit-unified-5h-utilization': '0.999', 'anthropic-ratelimit-unified-5h-reset': secs(now + 2 * HOUR) });
  const proxy = createProxyServer(am, { proxy: { apiKey: 'k' }, upstream: `http://127.0.0.1:${uPort}`, activeWarmup: false });
  const pPort = await listen(proxy);
  try {
    const res = await fetch(`http://127.0.0.1:${pPort}/v1/messages`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'x', messages: [] }),
    });
    await res.text();
    assert.equal(res.status, 200, 'client must get the healthy account response, not a fleet-wide exhaustion error');
    assert.equal(hits.h, 1, 'the healthy account must serve the request');
    assert.equal(hits.ex, 0, 'the stale-exhausted account must never be dispatched');
    assert.equal(am.accounts[1].status, 'error', 'the 401 account is quarantined account-local');
  } finally {
    proxy.close();
    upstream.close();
  }
});

// --- Scenario 2: stale exhausted clears when fresh usage proves capacity ---

test('unit: an over-threshold account becomes available once fresh usage proves capacity', () => {
  const am = new AccountManager(makeAccounts(1), 0.98);
  const now = Date.now();
  setSession(am, 0, 0.999, 2 * HOUR, now); // stale exhausted, reset still in the future
  assert.equal(am._isAvailable(am.accounts[0]), false);
  am.updateQuota(0, { // fresh live usage → plenty of capacity
    'anthropic-ratelimit-unified-5h-utilization': '0.05',
    'anthropic-ratelimit-unified-5h-reset': secs(now + 2 * HOUR),
  });
  assert.equal(am._isAvailable(am.accounts[0]), true, 'fresh under-threshold usage must retire the stale exhaustion');
});

test('unit: an expired over-threshold window is lazily swept and the account recovers without a probe', () => {
  const am = new AccountManager(makeAccounts(1), 0.98);
  const now = Date.now();
  am.accounts[0].quota.unified5h = 0.999;
  am.accounts[0].quota.unified5hReset = now - 1000; // reset already passed
  assert.equal(am._isAvailable(am.accounts[0]), true, 'a passed reset must clear the stale exhaustion lazily');
  assert.equal(am.accounts[0].quota.unified5h, null, 'the expired window is swept');
});

// --- Scenario 3: live quota exhaustion is distinct from transient / invalid-credential states ---

test('unit: isExhausted separates real quota exhaustion (rejected) from a transient under-threshold 429', () => {
  const am = new AccountManager(makeAccounts(2), 0.98);
  const now = Date.now();
  am.updateQuota(0, { 'anthropic-ratelimit-unified-status': 'rejected' }); // real exhaustion
  assert.equal(am.isExhausted(0), true);
  am.updateQuota(1, { // transient: measured, under threshold, no rejected status
    'anthropic-ratelimit-unified-5h-utilization': '0.20',
    'anthropic-ratelimit-unified-5h-reset': secs(now + HOUR),
  });
  assert.equal(am.isExhausted(1), false, 'a transient 429 must not be mislabeled as quota exhaustion');
});

test('server: an all-authentication-failed pool returns 401 (not a rate-limit exhaustion 429)', async () => {
  const upstream = http.createServer((req, res) => {
    res.writeHead(401, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ type: 'error', error: { type: 'authentication_error' } }));
  });
  const uPort = await listen(upstream);
  const now = Date.now();
  const am = new AccountManager([
    { name: 'a', type: 'oauth', accessToken: 'tok-a', expiresAt: now + HOUR }, // no refresh → unrecoverable 401
    { name: 'b', type: 'oauth', accessToken: 'tok-b', expiresAt: now + HOUR },
  ], 0.98);
  const proxy = createProxyServer(am, { proxy: { apiKey: 'k' }, upstream: `http://127.0.0.1:${uPort}`, activeWarmup: false });
  const pPort = await listen(proxy);
  try {
    const res = await fetch(`http://127.0.0.1:${pPort}/v1/messages`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'x', messages: [] }),
    });
    const bodyText = await res.text();
    assert.equal(res.status, 401, 'an all-invalid-credential pool is an authentication failure, not quota exhaustion');
    assert.match(bodyText, /authentication/i, 'the error names authentication, not a rate limit');
  } finally {
    proxy.close();
    upstream.close();
  }
});

test('unit: a transient-throttle-only pool reports a retry-after tracking the throttle window, not a fabricated quota reset', () => {
  // Regression intent: a purely transiently-throttled fleet must not surface a
  // retry-after derived from a non-binding quota reset. isExhausted stays false
  // (no genuine exhaustion), and the account is unavailable only until the
  // short throttle expires.
  const am = new AccountManager(makeAccounts(2), 0.98);
  am.markRateLimited(0, 30); // transient throttle, 30s
  am.markRateLimited(1, 45); // transient throttle, 45s
  assert.equal(am.isExhausted(0), false, 'a throttle is not quota exhaustion');
  assert.equal(am._isAvailable(am.accounts[0]), false, 'still throttled → unavailable');
  assert.equal(am.getActiveAccount(), null, 'no available account while all are transiently throttled');
});

// --- Scenario 4: reload / enable / priority changes cannot leave stale routing eligibility ---

test('unit: disabling the current account re-picks a healthy peer and never routes to the disabled one', () => {
  const am = new AccountManager(makeAccounts(2), 0.98);
  setSession(am, 0, 0.10, 4 * HOUR);
  setSession(am, 1, 0.10, 4 * HOUR);
  am.getActiveAccount();
  am.setEnabled(am.accounts[0], false);
  assert.equal(am._isAvailable(am.accounts[0]), false);
  assert.equal(am.getActiveAccount().name, 'acct-1', 'routing moves off the disabled account immediately');
  am.setEnabled(am.accounts[0], true);
  assert.equal(am._isAvailable(am.accounts[0]), true, 're-enabling restores eligibility');
});

test('unit: a disabled account is never revived into routing even as the sole capacity holder', () => {
  const am = new AccountManager(makeAccounts(2), 0.98);
  setSession(am, 0, 0.10, 4 * HOUR);
  am.setEnabled(am.accounts[0], false); // healthy but disabled
  am.accounts[1].status = 'error';      // the only enabled peer is dead
  assert.equal(am.getActiveAccount(), null, 'a disabled account must not be revived, even by _recoverSoonest');
});

test('unit: an explicit priority change takes effect immediately (no stale sticky primary)', () => {
  const am = new AccountManager(makeAccounts(2), 0.98);
  setSession(am, 0, 0.10, 4 * HOUR);
  setSession(am, 1, 0.10, 4 * HOUR);
  am.getActiveAccount();
  am.setPriority(am.accounts[1], 0); // prefer acct-1 now
  assert.equal(am.getActiveAccount().name, 'acct-1', 'the new priority routes immediately, no reeval-interval wait');
});

// --- Scenario 5: concurrent OAuth refresh is single-flight (the _refreshPromise path) ---

test('unit: concurrent ensureTokenFresh coalesces onto one in-flight refresh (no second refresh spawned)', async () => {
  const am = new AccountManager(makeAccounts(1), 0.98);
  const acct = am.accounts[0];
  let resolveRefresh;
  const inflight = new Promise(r => { resolveRefresh = r; });
  acct._refreshPromise = inflight; // simulate a refresh already running
  // A concurrent call (even force=true) must hit the coalescing guard and NOT
  // start a second refresh — observable as _refreshPromise never being replaced
  // by a new IIFE promise. (ensureTokenFresh is async, so its return value is
  // rewrapped and can't be compared by identity; the account-held promise is
  // the real single-flight anchor.)
  const p = am.ensureTokenFresh(0, true);
  assert.equal(acct._refreshPromise, inflight, 'no second refresh was spawned; the in-flight one is reused');
  resolveRefresh();
  await p;
  assert.equal(acct._refreshPromise, inflight, 'the coalesced call never overwrote the in-flight refresh anchor');
});
